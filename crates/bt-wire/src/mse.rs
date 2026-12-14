//! Pure-Rust fail-closed MSE/PE (BEP 8) stream-obfuscation state machine, 768-bit MODP DH,
//! and ARCFOUR drop-1024.
//!
//! Note: MSE/PE is stream **obfuscation** (resisting stateless DPI / hiding the info-hash from
//! casual passive observers), not confidentiality. Use a VPN or overlay compartment for
//! transport confidentiality.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use bt_metainfo::InfoHashV1;
use num_bigint::BigUint;
use sha1::{Digest as _, Sha1};
use zeroize::{Zeroize, Zeroizing};

use crate::handshake::HANDSHAKE_HEADER;
use crate::{MsePolicy, WireError};

/// Fixed length of BEP 8 Diffie-Hellman public keys and shared secret `S` in bytes (768 bits).
pub const DH_KEY_LEN: usize = 96;

/// Maximum padding length permitted for MSE `PadA`, `PadB`, `PadC`, and `PadD`.
pub const MSE_MAX_PAD: usize = 512;

/// Number of initial RC4 keystream bytes discarded per BEP 8 (`drop-1024`).
pub const MSE_RC4_DROP: usize = 1024;

/// Verification constant (`VC` = 8 zero bytes) used in MSE steps 3 and 4.
pub const MSE_VC: [u8; 8] = [0_u8; 8];

/// MSE `crypto_provide` / `crypto_select` bit for plaintext post-handshake transport.
pub const MSE_CRYPTO_PLAINTEXT: u32 = 0x0000_0001;

/// MSE `crypto_provide` / `crypto_select` bit for RC4 stream obfuscation.
pub const MSE_CRYPTO_RC4: u32 = 0x0000_0002;

/// Maximum buffered `PadA` + `req1` scan window (`512 + 20 = 532` bytes).
const MAX_REQ1_SCAN_BYTES: usize = MSE_MAX_PAD + 20;

/// Maximum buffered `PadB` + `VC` scan window (`512 + 8 = 520` bytes).
const MAX_VC_SCAN_BYTES: usize = MSE_MAX_PAD + 8;

/// BEP 8 / MSE/PE 768-bit Diffie-Hellman safe prime `P` (`G = 2`), big-endian.
pub const MSE_DH_PRIME: [u8; DH_KEY_LEN] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x3A, 0x36, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x05, 0x63,
];

/// `MSE_DH_PRIME - 1` (last byte `0x63 -> 0x62`).
const MSE_DH_PRIME_MINUS_ONE: [u8; DH_KEY_LEN] = {
    let mut bytes = MSE_DH_PRIME;
    bytes[DH_KEY_LEN - 1] = 0x62;
    bytes
};

/// Pure-Rust clean-room ARCFOUR (RC4) stream cipher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arcfour {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Arcfour {
    /// Initializes an ARCFOUR cipher instance from `key`.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mut s = [0_u8; 256];
        for (idx, slot) in s.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        if !key.is_empty() {
            let mut j: u8 = 0;
            for idx in 0_usize..256 {
                let s_idx = s.get(idx).copied().unwrap_or(0);
                let k_idx = idx.checked_rem(key.len()).unwrap_or(0);
                let k_byte = key.get(k_idx).copied().unwrap_or(0);
                j = j.wrapping_add(s_idx).wrapping_add(k_byte);
                s.swap(idx, usize::from(j));
            }
        }
        Self { s, i: 0, j: 0 }
    }

    /// Generates the next keystream byte.
    #[inline]
    pub fn next_byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        let si = usize::from(self.i);
        let s_i = self.s.get(si).copied().unwrap_or(0);
        self.j = self.j.wrapping_add(s_i);
        let sj = usize::from(self.j);
        let s_j = self.s.get(sj).copied().unwrap_or(0);
        self.s.swap(si, sj);
        let sum = usize::from(s_i.wrapping_add(s_j));
        self.s.get(sum).copied().unwrap_or(0)
    }

    /// Discards `count` keystream bytes (used for BEP 8 `drop-1024`).
    pub fn discard(&mut self, count: usize) {
        let mut i = self.i;
        let mut j = self.j;
        let s = &mut self.s;
        for _ in 0..count {
            i = i.wrapping_add(1);
            let si = usize::from(i);
            let s_i = s.get(si).copied().unwrap_or(0);
            j = j.wrapping_add(s_i);
            let sj = usize::from(j);
            s.swap(si, sj);
        }
        self.i = i;
        self.j = j;
    }

    /// XORs `data` in place with the keystream using a register-hoisted slice loop.
    pub fn apply(&mut self, data: &mut [u8]) {
        let mut i = self.i;
        let mut j = self.j;
        let s = &mut self.s;
        for byte in data {
            i = i.wrapping_add(1);
            let si = usize::from(i);
            let s_i = s.get(si).copied().unwrap_or(0);
            j = j.wrapping_add(s_i);
            let sj = usize::from(j);
            let s_j = s.get(sj).copied().unwrap_or(0);
            s.swap(si, sj);
            let sum = usize::from(s_i.wrapping_add(s_j));
            *byte ^= s.get(sum).copied().unwrap_or(0);
        }
        self.i = i;
        self.j = j;
    }

    /// Returns the next `len` keystream bytes without advancing `self`.
    #[must_use]
    pub fn peek_keystream(&self, len: usize) -> Vec<u8> {
        let mut clone = self.clone();
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(clone.next_byte());
        }
        out
    }

    /// Applies keystream across scatter-gather `chunks` strictly up to `barrier_bytes`,
    /// leaving all bytes at offset `>= barrier_bytes` untouched plaintext.
    pub fn apply_with_barrier(&mut self, chunks: &mut [&mut [u8]], mut barrier_bytes: usize) {
        for chunk in chunks {
            if barrier_bytes == 0 {
                break;
            }
            let take = chunk.len().min(barrier_bytes);
            if let Some(prefix) = chunk.get_mut(..take) {
                self.apply(prefix);
            }
            barrier_bytes = barrier_bytes.saturating_sub(take);
        }
    }
}

impl Zeroize for Arcfour {
    fn zeroize(&mut self) {
        self.s.zeroize();
        self.i.zeroize();
        self.j.zeroize();
    }
}

impl Drop for Arcfour {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// 768-bit MODP Diffie-Hellman key pair for MSE/PE (`G = 2`, `P = MSE_DH_PRIME`).
///
/// Private key material is redacted in `Debug` output and zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct DhKeyPair {
    private: [u8; DH_KEY_LEN],
    public: [u8; DH_KEY_LEN],
}

impl std::fmt::Debug for DhKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DhKeyPair")
            .field("private", &"<REDACTED>")
            .field("public_len", &self.public.len())
            .finish()
    }
}

impl Drop for DhKeyPair {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

impl DhKeyPair {
    /// Generates an ephemeral DH key pair seeded directly from OS entropy (`getrandom`).
    pub fn generate_os() -> Result<Self, WireError> {
        let mut raw = [0_u8; 32];
        getrandom::fill(&mut raw).map_err(|_| {
            WireError::ProtocolViolation("OS entropy source unavailable for MSE DH".to_owned())
        })?;
        let kp = Self::from_seed_bytes(raw);
        raw.zeroize();
        Ok(kp)
    }

    /// Constructs a deterministic DH key pair from 32 seed bytes (clamped to `[2, P - 2]`).
    #[must_use]
    pub fn from_seed_bytes(mut seed: [u8; 32]) -> Self {
        // Ensure scalar is >= 2 by setting bit 1 if needed; 256-bit < 768-bit P - 2.
        if let Some(last) = seed.last_mut() {
            *last |= 0x02;
        }
        let priv_int = BigUint::from_bytes_be(&seed);
        seed.zeroize();
        let pub_int =
            BigUint::from(2_u32).modpow(&priv_int, &BigUint::from_bytes_be(&MSE_DH_PRIME));
        Self {
            private: biguint_to_96_be(&priv_int),
            public: biguint_to_96_be(&pub_int),
        }
    }

    /// Constructs a DH key pair from raw big-endian private key bytes (must lie in `[2, P - 2]`).
    pub fn from_private_bytes(raw: &[u8]) -> Result<Self, WireError> {
        let priv_int = BigUint::from_bytes_be(raw);
        let one = BigUint::from(1_u32);
        let p_minus_one = BigUint::from_bytes_be(&MSE_DH_PRIME_MINUS_ONE);
        if priv_int <= one || priv_int >= p_minus_one {
            return Err(WireError::MalformedHandshake);
        }
        let pub_int =
            BigUint::from(2_u32).modpow(&priv_int, &BigUint::from_bytes_be(&MSE_DH_PRIME));
        Ok(Self {
            private: biguint_to_96_be(&priv_int),
            public: biguint_to_96_be(&pub_int),
        })
    }

    /// Returns the 96-byte big-endian left-padded public key `Y = 2^X mod P`.
    #[must_use]
    pub const fn public_bytes(&self) -> &[u8; DH_KEY_LEN] {
        &self.public
    }

    /// Validates `peer_public` strictly in `[2, P - 2]` (rejecting `0, 1, P - 1, P, > P`)
    /// and returns the 96-byte big-endian left-padded shared secret `S = Y^X mod P`.
    pub fn compute_shared_secret(
        &self,
        peer_public: &[u8; DH_KEY_LEN],
    ) -> Result<[u8; DH_KEY_LEN], WireError> {
        let peer_y = validate_peer_public_key(peer_public)?;
        let p = BigUint::from_bytes_be(&MSE_DH_PRIME);
        let priv_int = BigUint::from_bytes_be(&self.private);
        let shared = peer_y.modpow(&priv_int, &p);
        Ok(biguint_to_96_be(&shared))
    }
}

fn random_mse_pad() -> Result<Vec<u8>, WireError> {
    let mut len_buf = [0_u8; 2];
    getrandom::fill(&mut len_buf).map_err(|_| {
        WireError::ProtocolViolation("OS entropy source unavailable for MSE padding".to_owned())
    })?;
    // Uniform non-zero length in 1..=MSE_MAX_PAD (512) with zero modulo bias.
    let len = usize::from(u16::from_le_bytes(len_buf) & 0x01FF).saturating_add(1);
    let mut pad = vec![0_u8; len];
    getrandom::fill(&mut pad).map_err(|_| {
        WireError::ProtocolViolation("OS entropy source unavailable for MSE padding".to_owned())
    })?;
    Ok(pad)
}

/// Validates a 96-byte DH public key, rejecting degenerate values `{0, 1, P - 1, P}` and `>= P`.
pub fn validate_peer_public_key(peer_public: &[u8; DH_KEY_LEN]) -> Result<BigUint, WireError> {
    let y = BigUint::from_bytes_be(peer_public);
    let one = BigUint::from(1_u32);
    let p_minus_one = BigUint::from_bytes_be(&MSE_DH_PRIME_MINUS_ONE);
    if y <= one || y >= p_minus_one {
        return Err(WireError::MalformedHandshake);
    }
    Ok(y)
}

fn biguint_to_96_be(val: &BigUint) -> [u8; DH_KEY_LEN] {
    let bytes = val.to_bytes_be();
    let mut out = [0_u8; DH_KEY_LEN];
    if bytes.len() <= DH_KEY_LEN {
        let start = DH_KEY_LEN.saturating_sub(bytes.len());
        if let Some(dst) = out.get_mut(start..) {
            dst.copy_from_slice(&bytes);
        }
    } else if let Some(src) = bytes.get(bytes.len().saturating_sub(DH_KEY_LEN)..) {
        out.copy_from_slice(src);
    }
    out
}

/// Computes `SHA-1("req1" || S)`.
#[must_use]
pub fn mse_req1_hash(shared_secret: &[u8; DH_KEY_LEN]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(b"req1");
    h.update(shared_secret);
    h.finalize().into()
}

/// Computes `SHA-1("req2" || SKEY)`.
#[must_use]
pub fn mse_req2_hash(skey: &InfoHashV1) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(b"req2");
    h.update(skey.0);
    h.finalize().into()
}

/// Computes `SHA-1("req3" || S)`.
#[must_use]
pub fn mse_req3_hash(shared_secret: &[u8; DH_KEY_LEN]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(b"req3");
    h.update(shared_secret);
    h.finalize().into()
}

/// Derives the initiator/responder RC4 stream keys `(keyA, keyB)`:
/// `keyA = SHA-1("keyA" || S || SKEY)`, `keyB = SHA-1("keyB" || S || SKEY)`.
#[must_use]
pub fn mse_stream_keys(
    shared_secret: &[u8; DH_KEY_LEN],
    skey: &InfoHashV1,
) -> ([u8; 20], [u8; 20]) {
    let mut ha = Sha1::new();
    ha.update(b"keyA");
    ha.update(shared_secret);
    ha.update(skey.0);

    let mut hb = Sha1::new();
    hb.update(b"keyB");
    hb.update(shared_secret);
    hb.update(skey.0);

    (ha.finalize().into(), hb.finalize().into())
}

/// XORs two 20-byte SHA-1 hashes (`a ^ b`).
#[must_use]
pub fn xor_hash20(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut out = [0_u8; 20];
    for (idx, dst) in out.iter_mut().enumerate() {
        let av = a.get(idx).copied().unwrap_or(0);
        let bv = b.get(idx).copied().unwrap_or(0);
        *dst = av ^ bv;
    }
    out
}

/// Bidirectional RC4 stream cipher pair for post-handshake MSE traffic (`drop-1024` already applied).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MseStreamCipher {
    enc: Arcfour,
    dec: Arcfour,
}

impl MseStreamCipher {
    /// Creates an `MseStreamCipher` pair with initial `1024`-byte discard applied to both keys.
    #[must_use]
    pub fn from_keys(enc_key: &[u8], dec_key: &[u8]) -> Self {
        let mut enc = Arcfour::new(enc_key);
        enc.discard(MSE_RC4_DROP);
        let mut dec = Arcfour::new(dec_key);
        dec.discard(MSE_RC4_DROP);
        Self { enc, dec }
    }

    /// Encrypts outbound bytes in place.
    pub fn encrypt(&mut self, buf: &mut [u8]) {
        self.enc.apply(buf);
    }

    /// Decrypts inbound bytes in place.
    pub fn decrypt(&mut self, buf: &mut [u8]) {
        self.dec.apply(buf);
    }

    /// Encrypts scatter-gather outbound buffers up to `barrier_bytes`, leaving the rest plaintext.
    pub fn encrypt_with_barrier(&mut self, chunks: &mut [&mut [u8]], barrier_bytes: usize) {
        self.enc.apply_with_barrier(chunks, barrier_bytes);
    }
}

impl Zeroize for MseStreamCipher {
    fn zeroize(&mut self) {
        self.enc.zeroize();
        self.dec.zeroize();
    }
}

/// Negotiated post-MSE transport mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MseSessionMode {
    Plaintext,
    Encrypted(Box<MseStreamCipher>),
}

impl MseSessionMode {
    /// Applies outbound encryption if RC4 was negotiated.
    pub fn encrypt(&mut self, buf: &mut [u8]) {
        self.encrypt_in_place(buf);
    }

    /// Applies outbound encryption in place if RC4 was negotiated.
    pub fn encrypt_in_place(&mut self, buf: &mut [u8]) {
        if let Self::Encrypted(cipher) = self {
            cipher.encrypt(buf);
        }
    }

    /// Applies inbound decryption if RC4 was negotiated.
    pub fn decrypt(&mut self, buf: &mut [u8]) {
        self.decrypt_in_place(buf);
    }

    /// Applies inbound decryption in place if RC4 was negotiated.
    pub fn decrypt_in_place(&mut self, buf: &mut [u8]) {
        if let Self::Encrypted(cipher) = self {
            cipher.decrypt(buf);
        }
    }

    /// Returns `true` if RC4 stream encryption is active.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted(_))
    }
}

/// Result of advancing an [`MseInitiator`] or [`MseResponder`] with inbound bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MseStepOutcome {
    /// Handshake still in progress; more peer bytes are required.
    Pending,
    /// Handshake completed cleanly (or immediately skipped under `Disabled`/plaintext fallback).
    Completed {
        matched_skey: Option<InfoHashV1>,
        mode: MseSessionMode,
        /// Decrypted initial payload (`IA`) plus any already-decrypted trailing application bytes.
        trailing_data: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
enum InitiatorState {
    WaitYb {
        rx_buf: Vec<u8>,
    },
    WaitVc {
        rx_buf: Vec<u8>,
        enc: Arcfour,
        dec: Arcfour,
        expected_vc: [u8; 8],
    },
    WaitCryptoSelect {
        rx_buf: Vec<u8>,
        enc: Arcfour,
        dec: Arcfour,
    },
    WaitPadD {
        remaining_pad_d: usize,
        rx_buf: Vec<u8>,
        enc: Arcfour,
        dec: Arcfour,
        selected: u32,
    },
    Done,
}

/// Pure sans-I/O MSE/PE initiator (outbound peer connection).
#[derive(Clone, Debug)]
pub struct MseInitiator {
    policy: MsePolicy,
    info_hash: InfoHashV1,
    keypair: DhKeyPair,
    pad_c: Vec<u8>,
    initial_payload: Vec<u8>,
    outbound: Vec<u8>,
    state: InitiatorState,
}

impl MseInitiator {
    /// Creates an MSE initiator using OS CSPRNG keys and random non-zero-length `PadA`/`PadC`.
    pub fn new(
        policy: MsePolicy,
        info_hash: InfoHashV1,
        initial_payload: Vec<u8>,
    ) -> Result<Self, WireError> {
        if policy == MsePolicy::Disabled {
            return Self::with_params(
                policy,
                info_hash,
                DhKeyPair::from_seed_bytes([0x5A_u8; 32]),
                Vec::new(),
                Vec::new(),
                initial_payload,
            );
        }
        let keypair = DhKeyPair::generate_os()?;
        let pad_a = random_mse_pad()?;
        let pad_c = random_mse_pad()?;
        Self::with_params(policy, info_hash, keypair, pad_a, pad_c, initial_payload)
    }

    /// Creates an MSE initiator with explicit DH key pair and `PadA`/`PadC` (enforcing `<= 512`).
    pub fn with_params(
        policy: MsePolicy,
        info_hash: InfoHashV1,
        keypair: DhKeyPair,
        pad_a: Vec<u8>,
        pad_c: Vec<u8>,
        initial_payload: Vec<u8>,
    ) -> Result<Self, WireError> {
        if pad_a.len() > MSE_MAX_PAD || pad_c.len() > MSE_MAX_PAD {
            return Err(WireError::MalformedHandshake);
        }
        if u16::try_from(initial_payload.len()).is_err() {
            return Err(WireError::FrameTooLarge(
                u32::try_from(initial_payload.len()).unwrap_or(u32::MAX),
            ));
        }
        let mut outbound = Vec::new();
        let state = if policy == MsePolicy::Disabled {
            outbound.extend_from_slice(&initial_payload);
            InitiatorState::Done
        } else {
            outbound.reserve(DH_KEY_LEN.saturating_add(pad_a.len()));
            outbound.extend_from_slice(keypair.public_bytes());
            outbound.extend_from_slice(&pad_a);
            InitiatorState::WaitYb { rx_buf: Vec::new() }
        };

        Ok(Self {
            policy,
            info_hash,
            keypair,
            pad_c,
            initial_payload,
            outbound,
            state,
        })
    }

    /// Drains any pending outbound handshake bytes to transmit to the peer.
    pub fn take_outbound(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.outbound)
    }

    /// Returns `true` if `MsePolicy::Disabled` already completed on construction.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        matches!(self.state, InitiatorState::Done)
    }

    /// Feeds incoming bytes from the peer (safe against 1-byte fragmentation and giant slices).
    pub fn feed_input(&mut self, mut input: &[u8]) -> Result<MseStepOutcome, WireError> {
        if self.policy == MsePolicy::Disabled {
            self.state = InitiatorState::Done;
            return Ok(MseStepOutcome::Completed {
                matched_skey: Some(self.info_hash),
                mode: MseSessionMode::Plaintext,
                trailing_data: input.to_vec(),
            });
        }

        // Feed incrementally in bounded chunks so invalid peers fail immediately without
        // buffering megabytes of hostile input.
        while !input.is_empty() {
            let step_cap = match &self.state {
                InitiatorState::WaitYb { rx_buf } => DH_KEY_LEN.saturating_sub(rx_buf.len()).max(1),
                InitiatorState::WaitVc { rx_buf, .. } => {
                    MAX_VC_SCAN_BYTES.saturating_sub(rx_buf.len()).clamp(1, 64)
                }
                InitiatorState::WaitCryptoSelect { rx_buf, .. } => {
                    6_usize.saturating_sub(rx_buf.len()).max(1)
                }
                InitiatorState::WaitPadD {
                    remaining_pad_d,
                    rx_buf,
                    ..
                } => remaining_pad_d.saturating_sub(rx_buf.len()).max(1),
                InitiatorState::Done => {
                    return Err(WireError::ProtocolViolation(
                        "MSE initiator already completed".to_owned(),
                    ));
                }
            };

            let take = input.len().min(step_cap);
            let Some((piece, rest)) = input.split_at_checked(take) else {
                break;
            };
            input = rest;

            if let Some(mut completed) = self.step_chunk(piece)? {
                if let MseStepOutcome::Completed {
                    ref mut mode,
                    ref mut trailing_data,
                    ..
                } = completed
                    && !input.is_empty()
                {
                    let mut tail = input.to_vec();
                    mode.decrypt(&mut tail);
                    trailing_data.extend_from_slice(&tail);
                }
                return Ok(completed);
            }
        }

        Ok(MseStepOutcome::Pending)
    }

    fn step_chunk(&mut self, piece: &[u8]) -> Result<Option<MseStepOutcome>, WireError> {
        let state = std::mem::replace(&mut self.state, InitiatorState::Done);
        match state {
            InitiatorState::WaitYb { mut rx_buf } => {
                rx_buf.extend_from_slice(piece);
                let prefix_len = rx_buf.len().min(HANDSHAKE_HEADER.len());
                if rx_buf.get(..prefix_len) == HANDSHAKE_HEADER.get(..prefix_len)
                    && rx_buf.len() >= HANDSHAKE_HEADER.len()
                {
                    return Err(WireError::MsePolicyRejected);
                }
                if rx_buf.len() < DH_KEY_LEN {
                    self.state = InitiatorState::WaitYb { rx_buf };
                    return Ok(None);
                }

                let mut yb = [0_u8; DH_KEY_LEN];
                let Some(yb_slice) = rx_buf.get(..DH_KEY_LEN) else {
                    return Err(WireError::MalformedHandshake);
                };
                yb.copy_from_slice(yb_slice);
                let shared_secret = Zeroizing::new(self.keypair.compute_shared_secret(&yb)?);

                let (raw_key_a, raw_key_b) = mse_stream_keys(&shared_secret, &self.info_hash);
                let key_a = Zeroizing::new(raw_key_a);
                let key_b = Zeroizing::new(raw_key_b);
                let mut enc = Arcfour::new(&*key_a);
                enc.discard(MSE_RC4_DROP);
                let mut dec = Arcfour::new(&*key_b);
                dec.discard(MSE_RC4_DROP);

                let expected_vc_vec = Zeroizing::new(dec.peek_keystream(MSE_VC.len()));
                let mut expected_vc = [0_u8; 8];
                expected_vc.copy_from_slice(&expected_vc_vec);

                // Step 3: HASH('req1', S) || (HASH('req2', SKEY) ^ HASH('req3', S)) ||
                //         ENCRYPT(VC, crypto_provide, len(PadC), PadC, len(IA), IA)
                let req1 = mse_req1_hash(&shared_secret);
                let req2 = mse_req2_hash(&self.info_hash);
                let req3 = mse_req3_hash(&shared_secret);
                let xor_req = xor_hash20(&req2, &req3);

                self.outbound.extend_from_slice(&req1);
                self.outbound.extend_from_slice(&xor_req);

                let crypto_provide = match self.policy {
                    MsePolicy::Required => MSE_CRYPTO_RC4,
                    MsePolicy::Preferred => MSE_CRYPTO_PLAINTEXT | MSE_CRYPTO_RC4,
                    MsePolicy::Disabled => 0,
                };
                let pad_c_len = u16::try_from(self.pad_c.len()).unwrap_or(0);
                let ia_len = u16::try_from(self.initial_payload.len()).unwrap_or(0);

                let mut enc_block = Vec::with_capacity(
                    16_usize
                        .saturating_add(self.pad_c.len())
                        .saturating_add(self.initial_payload.len()),
                );
                enc_block.extend_from_slice(&MSE_VC);
                enc_block.extend_from_slice(&crypto_provide.to_be_bytes());
                enc_block.extend_from_slice(&pad_c_len.to_be_bytes());
                enc_block.extend_from_slice(&self.pad_c);
                enc_block.extend_from_slice(&ia_len.to_be_bytes());
                enc_block.extend_from_slice(&self.initial_payload);
                enc.apply(&mut enc_block);
                self.outbound.extend_from_slice(&enc_block);

                let leftover = rx_buf.get(DH_KEY_LEN..).unwrap_or(&[]).to_vec();
                self.state = InitiatorState::WaitVc {
                    rx_buf: leftover,
                    enc,
                    dec,
                    expected_vc,
                };
                self.advance_post_yb()
            }
            other => {
                self.state = other;
                self.append_and_advance(piece)
            }
        }
    }

    fn append_and_advance(&mut self, piece: &[u8]) -> Result<Option<MseStepOutcome>, WireError> {
        match &mut self.state {
            InitiatorState::WaitVc { rx_buf, .. }
            | InitiatorState::WaitCryptoSelect { rx_buf, .. }
            | InitiatorState::WaitPadD { rx_buf, .. } => rx_buf.extend_from_slice(piece),
            InitiatorState::WaitYb { .. } | InitiatorState::Done => {}
        }
        self.advance_post_yb()
    }

    fn advance_post_yb(&mut self) -> Result<Option<MseStepOutcome>, WireError> {
        loop {
            let state = std::mem::replace(&mut self.state, InitiatorState::Done);
            match state {
                InitiatorState::WaitVc {
                    rx_buf,
                    enc,
                    mut dec,
                    expected_vc,
                } => {
                    if let Some(pos) = find_subslice(&rx_buf, &expected_vc, MSE_MAX_PAD) {
                        // Consume the 8 VC bytes from dec keystream.
                        dec.discard(MSE_VC.len());
                        let after_vc = pos.saturating_add(MSE_VC.len());
                        let leftover = rx_buf.get(after_vc..).unwrap_or(&[]).to_vec();
                        self.state = InitiatorState::WaitCryptoSelect {
                            rx_buf: leftover,
                            enc,
                            dec,
                        };
                        continue;
                    }
                    if rx_buf.len() >= MAX_VC_SCAN_BYTES {
                        return Err(WireError::MalformedHandshake);
                    }
                    self.state = InitiatorState::WaitVc {
                        rx_buf,
                        enc,
                        dec,
                        expected_vc,
                    };
                    return Ok(None);
                }
                InitiatorState::WaitCryptoSelect {
                    rx_buf,
                    enc,
                    mut dec,
                } => {
                    if rx_buf.len() < 6 {
                        self.state = InitiatorState::WaitCryptoSelect { rx_buf, enc, dec };
                        return Ok(None);
                    }
                    let mut hdr = [0_u8; 6];
                    let Some(hdr_src) = rx_buf.get(..6) else {
                        return Err(WireError::MalformedHandshake);
                    };
                    hdr.copy_from_slice(hdr_src);
                    dec.apply(&mut hdr);

                    let selected = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                    let pad_d_len = u16::from_be_bytes([hdr[4], hdr[5]]);

                    match self.policy {
                        MsePolicy::Required => {
                            if selected != MSE_CRYPTO_RC4 {
                                return Err(WireError::MsePolicyRejected);
                            }
                        }
                        MsePolicy::Preferred => {
                            if selected != MSE_CRYPTO_RC4 && selected != MSE_CRYPTO_PLAINTEXT {
                                return Err(WireError::MsePolicyRejected);
                            }
                        }
                        MsePolicy::Disabled => {
                            return Err(WireError::MsePolicyRejected);
                        }
                    }

                    let pad_d_usize = usize::from(pad_d_len);
                    if pad_d_usize > MSE_MAX_PAD {
                        return Err(WireError::MalformedHandshake);
                    }
                    let leftover = rx_buf.get(6..).unwrap_or(&[]).to_vec();
                    self.state = InitiatorState::WaitPadD {
                        remaining_pad_d: pad_d_usize,
                        rx_buf: leftover,
                        enc,
                        dec,
                        selected,
                    };
                    continue;
                }
                InitiatorState::WaitPadD {
                    remaining_pad_d,
                    rx_buf,
                    enc,
                    mut dec,
                    selected,
                } => {
                    if rx_buf.len() < remaining_pad_d {
                        self.state = InitiatorState::WaitPadD {
                            remaining_pad_d,
                            rx_buf,
                            enc,
                            dec,
                            selected,
                        };
                        return Ok(None);
                    }
                    dec.discard(remaining_pad_d);
                    let mut trailing = rx_buf.get(remaining_pad_d..).unwrap_or(&[]).to_vec();
                    let mode = if selected == MSE_CRYPTO_RC4 {
                        dec.apply(&mut trailing);
                        MseSessionMode::Encrypted(Box::new(MseStreamCipher { enc, dec }))
                    } else {
                        MseSessionMode::Plaintext
                    };
                    self.state = InitiatorState::Done;
                    return Ok(Some(MseStepOutcome::Completed {
                        matched_skey: Some(self.info_hash),
                        mode,
                        trailing_data: trailing,
                    }));
                }
                other => {
                    self.state = other;
                    return Ok(None);
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
enum ResponderState {
    WaitPlaintextHeader {
        rx_buf: Vec<u8>,
    },
    WaitYaOrPlaintext {
        rx_buf: Vec<u8>,
    },
    WaitReq1 {
        rx_buf: Vec<u8>,
        shared_secret: Zeroizing<[u8; DH_KEY_LEN]>,
        req1_expected: [u8; 20],
    },
    WaitXorAndHeader {
        rx_buf: Vec<u8>,
        shared_secret: Zeroizing<[u8; DH_KEY_LEN]>,
    },
    WaitPadCAndIaLen {
        remaining_pad_c: usize,
        rx_buf: Vec<u8>,
        enc: Arcfour,
        dec: Arcfour,
        skey: InfoHashV1,
        selected: u32,
    },
    WaitIa {
        remaining_ia: usize,
        rx_buf: Vec<u8>,
        enc: Arcfour,
        dec: Arcfour,
        skey: InfoHashV1,
        selected: u32,
    },
    Done,
}

/// Shared `O(1)` lookup callback mapping `SHA1("req2" || info_hash)` -> `InfoHashV1`.
pub type MseReq2Resolver = Arc<dyn Fn(&[u8; 20]) -> Option<InfoHashV1> + Send + Sync>;

#[derive(Clone)]
enum Req2Lookup {
    Map(BTreeMap<[u8; 20], InfoHashV1>),
    Resolver(MseReq2Resolver),
}

impl fmt::Debug for Req2Lookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Map(m) => f.debug_tuple("Map").field(&m.len()).finish(),
            Self::Resolver(_) => f.write_str("Resolver(<fn>)"),
        }
    }
}

impl Req2Lookup {
    fn get(&self, req2: &[u8; 20]) -> Option<InfoHashV1> {
        match self {
            Self::Map(m) => m.get(req2).copied(),
            Self::Resolver(r) => r(req2),
        }
    }
}

/// Pure sans-I/O MSE/PE responder (inbound peer connection) with `O(1)` / `O(log T)` multi-torrent `SKEY` demux.
#[derive(Clone, Debug)]
pub struct MseResponder {
    policy: MsePolicy,
    keypair: DhKeyPair,
    pad_b: Vec<u8>,
    pad_d: Vec<u8>,
    req2_lookup: Req2Lookup,
    outbound: Vec<u8>,
    state: ResponderState,
}

impl MseResponder {
    /// Creates an MSE responder using OS CSPRNG keys and random non-zero-length `PadB`/`PadD`.
    pub fn new(policy: MsePolicy, allowed_hashes: &[InfoHashV1]) -> Result<Self, WireError> {
        if policy == MsePolicy::Disabled {
            return Self::with_params(
                policy,
                allowed_hashes,
                DhKeyPair::from_seed_bytes([0xA5_u8; 32]),
                Vec::new(),
                Vec::new(),
            );
        }
        let keypair = DhKeyPair::generate_os()?;
        let pad_b = random_mse_pad()?;
        let pad_d = random_mse_pad()?;
        Self::with_params(policy, allowed_hashes, keypair, pad_b, pad_d)
    }

    /// Creates an MSE responder backed by an `O(1)` shared `req2` resolver callback,
    /// avoiding `O(T)` infohash cloning and SHA-1 recomputation per inbound accept.
    pub fn new_with_resolver(
        policy: MsePolicy,
        resolver: MseReq2Resolver,
    ) -> Result<Self, WireError> {
        if policy == MsePolicy::Disabled {
            return Self::with_params_lookup(
                policy,
                Req2Lookup::Resolver(resolver),
                DhKeyPair::from_seed_bytes([0xA5_u8; 32]),
                Vec::new(),
                Vec::new(),
            );
        }
        let keypair = DhKeyPair::generate_os()?;
        let pad_b = random_mse_pad()?;
        let pad_d = random_mse_pad()?;
        Self::with_params_lookup(
            policy,
            Req2Lookup::Resolver(resolver),
            keypair,
            pad_b,
            pad_d,
        )
    }

    /// Creates an MSE responder with explicit DH key pair and `PadB`/`PadD` (enforcing `<= 512`).
    pub fn with_params(
        policy: MsePolicy,
        allowed_hashes: &[InfoHashV1],
        keypair: DhKeyPair,
        pad_b: Vec<u8>,
        pad_d: Vec<u8>,
    ) -> Result<Self, WireError> {
        let mut req2_index = BTreeMap::new();
        for &ih in allowed_hashes {
            req2_index.insert(mse_req2_hash(&ih), ih);
        }
        Self::with_params_lookup(policy, Req2Lookup::Map(req2_index), keypair, pad_b, pad_d)
    }

    fn with_params_lookup(
        policy: MsePolicy,
        req2_lookup: Req2Lookup,
        keypair: DhKeyPair,
        pad_b: Vec<u8>,
        pad_d: Vec<u8>,
    ) -> Result<Self, WireError> {
        if pad_b.len() > MSE_MAX_PAD || pad_d.len() > MSE_MAX_PAD {
            return Err(WireError::MalformedHandshake);
        }
        let state = match policy {
            MsePolicy::Disabled => ResponderState::WaitPlaintextHeader { rx_buf: Vec::new() },
            MsePolicy::Preferred | MsePolicy::Required => {
                ResponderState::WaitYaOrPlaintext { rx_buf: Vec::new() }
            }
        };
        Ok(Self {
            policy,
            keypair,
            pad_b,
            pad_d,
            req2_lookup,
            outbound: Vec::new(),
            state,
        })
    }

    /// Drains any pending outbound MSE bytes to send to the peer.
    pub fn take_outbound(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.outbound)
    }

    /// Feeds incoming bytes from the peer (safe against 1-byte fragmentation and giant slices).
    pub fn feed_input(&mut self, mut input: &[u8]) -> Result<MseStepOutcome, WireError> {
        while !input.is_empty() {
            let step_cap = match &self.state {
                ResponderState::WaitPlaintextHeader { rx_buf } => {
                    HANDSHAKE_HEADER.len().saturating_sub(rx_buf.len()).max(1)
                }
                ResponderState::WaitYaOrPlaintext { rx_buf } => {
                    if rx_buf.len() < HANDSHAKE_HEADER.len() {
                        HANDSHAKE_HEADER.len().saturating_sub(rx_buf.len()).max(1)
                    } else {
                        DH_KEY_LEN.saturating_sub(rx_buf.len()).max(1)
                    }
                }
                ResponderState::WaitReq1 { rx_buf, .. } => MAX_REQ1_SCAN_BYTES
                    .saturating_sub(rx_buf.len())
                    .clamp(1, 64),
                ResponderState::WaitXorAndHeader { rx_buf, .. } => {
                    34_usize.saturating_sub(rx_buf.len()).max(1)
                }
                ResponderState::WaitPadCAndIaLen {
                    remaining_pad_c,
                    rx_buf,
                    ..
                } => remaining_pad_c
                    .saturating_add(2)
                    .saturating_sub(rx_buf.len())
                    .max(1),
                ResponderState::WaitIa {
                    remaining_ia,
                    rx_buf,
                    ..
                } => remaining_ia.saturating_sub(rx_buf.len()).max(1),
                ResponderState::Done => {
                    return Err(WireError::ProtocolViolation(
                        "MSE responder already completed".to_owned(),
                    ));
                }
            };

            let take = input.len().min(step_cap);
            let Some((piece, rest)) = input.split_at_checked(take) else {
                break;
            };
            input = rest;

            if let Some(mut completed) = self.step_chunk(piece)? {
                if let MseStepOutcome::Completed {
                    ref mut mode,
                    ref mut trailing_data,
                    ..
                } = completed
                    && !input.is_empty()
                {
                    let mut tail = input.to_vec();
                    mode.decrypt(&mut tail);
                    trailing_data.extend_from_slice(&tail);
                }
                return Ok(completed);
            }
        }
        Ok(MseStepOutcome::Pending)
    }

    fn step_chunk(&mut self, piece: &[u8]) -> Result<Option<MseStepOutcome>, WireError> {
        match &mut self.state {
            ResponderState::WaitPlaintextHeader { rx_buf } => {
                rx_buf.extend_from_slice(piece);
                let prefix_len = rx_buf.len().min(HANDSHAKE_HEADER.len());
                if rx_buf.get(..prefix_len) != HANDSHAKE_HEADER.get(..prefix_len) {
                    return Err(WireError::MsePolicyRejected);
                }
                if rx_buf.len() >= HANDSHAKE_HEADER.len() {
                    let trailing = std::mem::take(rx_buf);
                    self.state = ResponderState::Done;
                    return Ok(Some(MseStepOutcome::Completed {
                        matched_skey: None,
                        mode: MseSessionMode::Plaintext,
                        trailing_data: trailing,
                    }));
                }
                return Ok(None);
            }
            ResponderState::WaitYaOrPlaintext { rx_buf } => {
                rx_buf.extend_from_slice(piece);
                let prefix_len = rx_buf.len().min(HANDSHAKE_HEADER.len());
                if rx_buf.get(..prefix_len) == HANDSHAKE_HEADER.get(..prefix_len)
                    && rx_buf.len() >= HANDSHAKE_HEADER.len()
                {
                    match self.policy {
                        MsePolicy::Required => return Err(WireError::MsePolicyRejected),
                        MsePolicy::Preferred => {
                            let trailing = std::mem::take(rx_buf);
                            self.state = ResponderState::Done;
                            return Ok(Some(MseStepOutcome::Completed {
                                matched_skey: None,
                                mode: MseSessionMode::Plaintext,
                                trailing_data: trailing,
                            }));
                        }
                        MsePolicy::Disabled => return Err(WireError::MsePolicyRejected),
                    }
                }
                if rx_buf.len() < DH_KEY_LEN {
                    return Ok(None);
                }
            }
            ResponderState::WaitReq1 { rx_buf, .. }
            | ResponderState::WaitXorAndHeader { rx_buf, .. }
            | ResponderState::WaitPadCAndIaLen { rx_buf, .. }
            | ResponderState::WaitIa { rx_buf, .. } => rx_buf.extend_from_slice(piece),
            ResponderState::Done => {
                return Err(WireError::ProtocolViolation(
                    "MSE responder already completed".to_owned(),
                ));
            }
        }

        self.advance()
    }

    fn advance(&mut self) -> Result<Option<MseStepOutcome>, WireError> {
        loop {
            let state = std::mem::replace(&mut self.state, ResponderState::Done);
            match state {
                ResponderState::WaitYaOrPlaintext { rx_buf } => {
                    if rx_buf.len() < DH_KEY_LEN {
                        self.state = ResponderState::WaitYaOrPlaintext { rx_buf };
                        return Ok(None);
                    }
                    let mut ya = [0_u8; DH_KEY_LEN];
                    let Some(ya_slice) = rx_buf.get(..DH_KEY_LEN) else {
                        return Err(WireError::MalformedHandshake);
                    };
                    ya.copy_from_slice(ya_slice);
                    let shared_secret = Zeroizing::new(self.keypair.compute_shared_secret(&ya)?);

                    // Step 2: send Yb || PadB
                    self.outbound.extend_from_slice(self.keypair.public_bytes());
                    self.outbound.extend_from_slice(&self.pad_b);

                    let req1_expected = mse_req1_hash(&shared_secret);
                    let leftover = rx_buf.get(DH_KEY_LEN..).unwrap_or(&[]).to_vec();
                    self.state = ResponderState::WaitReq1 {
                        rx_buf: leftover,
                        shared_secret,
                        req1_expected,
                    };
                }
                ResponderState::WaitReq1 {
                    rx_buf,
                    shared_secret,
                    req1_expected,
                } => {
                    if let Some(pos) = find_subslice(&rx_buf, &req1_expected, MSE_MAX_PAD) {
                        let after_req1 = pos.saturating_add(20);
                        let leftover = rx_buf.get(after_req1..).unwrap_or(&[]).to_vec();
                        self.state = ResponderState::WaitXorAndHeader {
                            rx_buf: leftover,
                            shared_secret,
                        };
                        continue;
                    }
                    if rx_buf.len() >= MAX_REQ1_SCAN_BYTES {
                        return Err(WireError::MalformedHandshake);
                    }
                    self.state = ResponderState::WaitReq1 {
                        rx_buf,
                        shared_secret,
                        req1_expected,
                    };
                    return Ok(None);
                }
                ResponderState::WaitXorAndHeader {
                    rx_buf,
                    shared_secret,
                } => {
                    if rx_buf.len() < 34 {
                        self.state = ResponderState::WaitXorAndHeader {
                            rx_buf,
                            shared_secret,
                        };
                        return Ok(None);
                    }
                    let mut xor_hash = [0_u8; 20];
                    let Some(xor_slice) = rx_buf.get(..20) else {
                        return Err(WireError::MalformedHandshake);
                    };
                    xor_hash.copy_from_slice(xor_slice);

                    let req3 = mse_req3_hash(&shared_secret);
                    let candidate_req2 = xor_hash20(&xor_hash, &req3);
                    let Some(skey) = self.req2_lookup.get(&candidate_req2) else {
                        return Err(WireError::MalformedHandshake);
                    };

                    let (raw_key_a, raw_key_b) = mse_stream_keys(&shared_secret, &skey);
                    let key_a = Zeroizing::new(raw_key_a);
                    let key_b = Zeroizing::new(raw_key_b);
                    let mut dec = Arcfour::new(&*key_a);
                    dec.discard(MSE_RC4_DROP);
                    let mut enc = Arcfour::new(&*key_b);
                    enc.discard(MSE_RC4_DROP);

                    let mut hdr = [0_u8; 14];
                    let Some(hdr_slice) = rx_buf.get(20..34) else {
                        return Err(WireError::MalformedHandshake);
                    };
                    hdr.copy_from_slice(hdr_slice);
                    dec.apply(&mut hdr);

                    if hdr.get(..8) != Some(&MSE_VC[..]) {
                        return Err(WireError::MalformedHandshake);
                    }

                    let crypto_provide = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                    let selected = match self.policy {
                        MsePolicy::Required => {
                            if (crypto_provide & MSE_CRYPTO_RC4) == 0 {
                                return Err(WireError::MsePolicyRejected);
                            }
                            MSE_CRYPTO_RC4
                        }
                        MsePolicy::Preferred => {
                            if (crypto_provide & MSE_CRYPTO_RC4) != 0 {
                                MSE_CRYPTO_RC4
                            } else if (crypto_provide & MSE_CRYPTO_PLAINTEXT) != 0 {
                                MSE_CRYPTO_PLAINTEXT
                            } else {
                                return Err(WireError::MsePolicyRejected);
                            }
                        }
                        MsePolicy::Disabled => return Err(WireError::MsePolicyRejected),
                    };

                    let pad_c_len = usize::from(u16::from_be_bytes([hdr[12], hdr[13]]));
                    if pad_c_len > MSE_MAX_PAD {
                        return Err(WireError::MalformedHandshake);
                    }

                    let leftover = rx_buf.get(34..).unwrap_or(&[]).to_vec();
                    self.state = ResponderState::WaitPadCAndIaLen {
                        remaining_pad_c: pad_c_len,
                        rx_buf: leftover,
                        enc,
                        dec,
                        skey,
                        selected,
                    };
                }
                ResponderState::WaitPadCAndIaLen {
                    remaining_pad_c,
                    rx_buf,
                    enc,
                    mut dec,
                    skey,
                    selected,
                } => {
                    let needed = remaining_pad_c.saturating_add(2);
                    if rx_buf.len() < needed {
                        self.state = ResponderState::WaitPadCAndIaLen {
                            remaining_pad_c,
                            rx_buf,
                            enc,
                            dec,
                            skey,
                            selected,
                        };
                        return Ok(None);
                    }
                    dec.discard(remaining_pad_c);
                    let mut ia_len_bytes = [0_u8; 2];
                    let Some(ia_slice) = rx_buf.get(remaining_pad_c..needed) else {
                        return Err(WireError::MalformedHandshake);
                    };
                    ia_len_bytes.copy_from_slice(ia_slice);
                    dec.apply(&mut ia_len_bytes);
                    let remaining_ia = usize::from(u16::from_be_bytes(ia_len_bytes));

                    let leftover = rx_buf.get(needed..).unwrap_or(&[]).to_vec();
                    self.state = ResponderState::WaitIa {
                        remaining_ia,
                        rx_buf: leftover,
                        enc,
                        dec,
                        skey,
                        selected,
                    };
                }
                ResponderState::WaitIa {
                    remaining_ia,
                    rx_buf,
                    mut enc,
                    mut dec,
                    skey,
                    selected,
                } => {
                    if rx_buf.len() < remaining_ia {
                        self.state = ResponderState::WaitIa {
                            remaining_ia,
                            rx_buf,
                            enc,
                            dec,
                            skey,
                            selected,
                        };
                        return Ok(None);
                    }
                    let mut ia = rx_buf.get(..remaining_ia).unwrap_or(&[]).to_vec();
                    dec.apply(&mut ia);

                    // Step 4: send ENCRYPT(VC, crypto_select, len(PadD), PadD)
                    let pad_d_len = u16::try_from(self.pad_d.len()).unwrap_or(0);
                    let mut step4 = Vec::with_capacity(14_usize.saturating_add(self.pad_d.len()));
                    step4.extend_from_slice(&MSE_VC);
                    step4.extend_from_slice(&selected.to_be_bytes());
                    step4.extend_from_slice(&pad_d_len.to_be_bytes());
                    step4.extend_from_slice(&self.pad_d);
                    enc.apply(&mut step4);
                    self.outbound.extend_from_slice(&step4);

                    let mut trailing = rx_buf.get(remaining_ia..).unwrap_or(&[]).to_vec();
                    let mode = if selected == MSE_CRYPTO_RC4 {
                        dec.apply(&mut trailing);
                        MseSessionMode::Encrypted(Box::new(MseStreamCipher { enc, dec }))
                    } else {
                        MseSessionMode::Plaintext
                    };
                    ia.extend_from_slice(&trailing);
                    self.state = ResponderState::Done;
                    return Ok(Some(MseStepOutcome::Completed {
                        matched_skey: Some(skey),
                        mode,
                        trailing_data: ia,
                    }));
                }
                other => {
                    self.state = other;
                    return Ok(None);
                }
            }
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8], max_start: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let limit = haystack.len().saturating_sub(needle.len()).min(max_start);
    for start in 0..=limit {
        let end = start.saturating_add(needle.len());
        if haystack.get(start..end) == Some(needle) {
            return Some(start);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arcfour_and_stream_cipher_zeroize_all_key_state() {
        let mut af = Arcfour::new(b"super-secret-rc4-key");
        af.discard(MSE_RC4_DROP);
        assert_ne!(af.s, [0_u8; 256]);
        assert!(af.i != 0 || af.j != 0);

        af.zeroize();
        assert_eq!(af.s, [0_u8; 256]);
        assert_eq!(af.i, 0);
        assert_eq!(af.j, 0);

        let mut cipher = MseStreamCipher::from_keys(b"enc-key-material", b"dec-key-material");
        assert_ne!(cipher.enc.s, [0_u8; 256]);
        assert_ne!(cipher.dec.s, [0_u8; 256]);
        cipher.zeroize();
        assert_eq!(cipher.enc.s, [0_u8; 256]);
        assert_eq!(cipher.dec.s, [0_u8; 256]);
        assert_eq!(cipher.enc.i, 0);
        assert_eq!(cipher.enc.j, 0);
        assert_eq!(cipher.dec.i, 0);
        assert_eq!(cipher.dec.j, 0);
    }

    #[test]
    fn mse_error_paths_transition_to_done_and_drop_secret_state() {
        let ih = InfoHashV1([0x11_u8; 20]);
        let kp_a = DhKeyPair::from_seed_bytes([0x33_u8; 32]);
        let kp_b = DhKeyPair::from_seed_bytes([0x44_u8; 32]);
        let mut resp = match MseResponder::with_params(
            MsePolicy::Required,
            &[ih],
            kp_b,
            Vec::new(),
            Vec::new(),
        ) {
            Ok(r) => r,
            Err(e) => panic!("responder init failed: {e}"),
        };

        // Step 1: send Ya, advancing responder to WaitReq1 (holding shared_secret).
        assert!(matches!(
            resp.feed_input(kp_a.public_bytes()),
            Ok(MseStepOutcome::Pending)
        ));
        assert!(matches!(resp.state, ResponderState::WaitReq1 { .. }));

        // Step 3 with valid req1 but bogus XOR(req2, req3) must fail and leave ResponderState::Done
        // so Zeroizing<[u8; DH_KEY_LEN]> is dropped and wiped rather than retained.
        let shared = match kp_a.compute_shared_secret(resp.keypair.public_bytes()) {
            Ok(s) => s,
            Err(e) => panic!("compute_shared_secret failed: {e}"),
        };
        let mut step3 = Vec::new();
        step3.extend_from_slice(&mse_req1_hash(&shared));
        step3.extend_from_slice(&[0xFF_u8; 34]); // invalid XOR hash + header
        let err = resp.feed_input(&step3);
        assert!(matches!(err, Err(WireError::MalformedHandshake)));
        assert!(matches!(resp.state, ResponderState::Done));
    }
}
