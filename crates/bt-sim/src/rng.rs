//! Deterministic PRNG contract and Xoshiro256++ implementation (`DeterministicRng`, `SimRng`).

/// Seedable deterministic pseudo-random number generator contract.
pub trait DeterministicRng: Send {
    /// Generates the next uniformly distributed `u64`.
    fn next_u64(&mut self) -> u64;

    /// Generates the next uniformly distributed `u32`.
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Generates a uniform floating-point number in `[0.0, 1.0)`.
    fn next_f64(&mut self) -> f64 {
        let mantissa = self.next_u64() >> 11;
        (mantissa as f64) * (1.0 / ((1_u64 << 53) as f64))
    }

    /// Fills `dest` with deterministic pseudo-random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            for (dst_byte, src_byte) in chunk.iter_mut().zip(word.iter()) {
                *dst_byte = *src_byte;
            }
        }
    }

    /// Generates an integer uniformly in `[0, upper_exclusive)`, or `0` if `upper_exclusive == 0`.
    fn gen_range_u64(&mut self, upper_exclusive: u64) -> u64 {
        if upper_exclusive <= 1 {
            return 0;
        }
        let Some(threshold) = upper_exclusive.wrapping_neg().checked_rem(upper_exclusive) else {
            return 0;
        };
        loop {
            let sample = self.next_u64();
            if sample >= threshold {
                return sample.checked_rem(upper_exclusive).unwrap_or(0);
            }
        }
    }

    /// Returns `true` with probability `probability` clamped to `[0.0, 1.0]`.
    fn gen_bool(&mut self, probability: f64) -> bool {
        if probability <= 0.0 || probability.is_nan() {
            return false;
        }
        if probability >= 1.0 {
            return true;
        }
        self.next_f64() < probability
    }
}

/// Deterministic Xoshiro256++ PRNG seeded via SplitMix64.
///
/// Uses pure integer wrapping operations for deterministic, panic-free
/// execution across all platforms without OS entropy calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimRng {
    state: [u64; 4],
}

impl SimRng {
    /// Creates a deterministic PRNG from a 64-bit seed.
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        let mut sm = seed;
        let s0 = splitmix64(&mut sm);
        let s1 = splitmix64(&mut sm);
        let s2 = splitmix64(&mut sm);
        let s3 = splitmix64(&mut sm);
        // Xoshiro256++ requires non-all-zero state; SplitMix64 over 4 consecutive
        // outputs already guarantees non-zero, and we keep an explicit fallback.
        let state = if (s0 | s1 | s2 | s3) == 0 {
            [0x9E37_79B9_7F4A_7C15, 1, 2, 3]
        } else {
            [s0, s1, s2, s3]
        };
        Self { state }
    }

    /// Derives an independent deterministic sub-PRNG stream from the current state.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        Self::from_seed(self.next_u64())
    }

    /// Fills `dest` with a seekable, deterministic byte pattern determined solely
    /// by `(seed, offset)` so arbitrary slice offsets verify without uniform bytes.
    pub fn fill_pattern_at(seed: u64, offset: u64, dest: &mut [u8]) {
        let mut cur_offset = offset;
        let mut written = 0_usize;
        while written < dest.len() {
            let block_idx = cur_offset / 8;
            let intra = (cur_offset % 8) as usize;
            let mut sm = seed ^ block_idx.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let word = splitmix64(&mut sm).to_le_bytes();
            let remain_in_word = 8_usize.saturating_sub(intra);
            let remain_in_dest = dest.len().saturating_sub(written);
            let copy_len = remain_in_word.min(remain_in_dest);
            if let (Some(dst_slice), Some(src_slice)) = (
                dest.get_mut(written..written.saturating_add(copy_len)),
                word.get(intra..intra.saturating_add(copy_len)),
            ) {
                dst_slice.copy_from_slice(src_slice);
            }
            written = written.saturating_add(copy_len);
            cur_offset = cur_offset.saturating_add(copy_len as u64);
        }
    }

    /// Computes a deterministic 64-bit FNV-1a digest for fast payload integrity checks.
    #[must_use]
    pub fn fnv1a_64(data: &[u8]) -> u64 {
        let mut hash = 0xCBF2_9CE4_8422_2325_u64;
        for &byte in data {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01B3);
        }
        hash
    }
}

impl DeterministicRng for SimRng {
    fn next_u64(&mut self) -> u64 {
        let result = self.state[0]
            .wrapping_add(self.state[3])
            .rotate_left(23)
            .wrapping_add(self.state[0]);

        let t = self.state[1] << 17;

        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];

        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);

        result
    }
}

const fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
