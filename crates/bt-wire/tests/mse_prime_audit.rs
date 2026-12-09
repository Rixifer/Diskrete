//! Security audit regression suite for the BEP 8 / MSE 768-bit Diffie-Hellman group:
//! - `MSE_DH_PRIME` is prime and a *safe* prime (`(P - 1) / 2` is also prime)
//! - `G = 2` generates the full order-`2q` group (no accidental small subgroup)
//! - `validate_peer_public_key` rejects every degenerate / small-subgroup element
//!   (`0`, `1`, `P - 1`, `P`, `P + 1`, `2^768 - 1`) and accepts the `[2, P - 2]` boundaries

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use bt_wire::{DH_KEY_LEN, MSE_DH_PRIME, validate_peer_public_key};
use num_bigint::BigUint;

/// Deterministic Miller-Rabin witnesses (first 16 primes); error bound `<= 4^-16` for a
/// composite, which is ample for a fixed public constant audited once per CI run.
const WITNESSES: [u32; 16] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53];

fn is_probable_prime(n: &BigUint) -> bool {
    let one = BigUint::from(1_u32);
    let two = BigUint::from(2_u32);
    if *n < two {
        return false;
    }
    if (n % &two) == BigUint::from(0_u32) {
        return *n == two;
    }
    let n_minus_one = n - &one;
    let mut d = n_minus_one.clone();
    let mut r = 0_u32;
    while (&d % &two) == BigUint::from(0_u32) {
        d >>= 1_u32;
        r = r.saturating_add(1);
    }
    'witness: for w in WITNESSES {
        let a = BigUint::from(w);
        if a >= n_minus_one {
            continue;
        }
        let mut x = a.modpow(&d, n);
        if x == one || x == n_minus_one {
            continue;
        }
        for _ in 1..r {
            x = x.modpow(&two, n);
            if x == n_minus_one {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

fn to_96_be(val: &BigUint) -> [u8; DH_KEY_LEN] {
    let bytes = val.to_bytes_be();
    let mut out = [0_u8; DH_KEY_LEN];
    let start = DH_KEY_LEN.saturating_sub(bytes.len());
    if let Some(dst) = out.get_mut(start..)
        && dst.len() == bytes.len()
    {
        dst.copy_from_slice(&bytes);
    }
    out
}

#[test]
fn mse_dh_prime_is_a_768_bit_safe_prime_and_two_generates_the_full_group() {
    let p = BigUint::from_bytes_be(&MSE_DH_PRIME);
    assert_eq!(p.bits(), 768, "MSE prime must be exactly 768 bits");
    assert!(is_probable_prime(&p), "MSE_DH_PRIME must be prime");

    let q = (&p - BigUint::from(1_u32)) >> 1_u32;
    assert!(
        is_probable_prime(&q),
        "(P - 1) / 2 must be prime (safe prime => only subgroups of order 1, 2, q, 2q)"
    );

    // 2 is a quadratic non-residue (P = 3 mod 8), so it generates the whole order-2q group.
    let two = BigUint::from(2_u32);
    let p_minus_one = &p - BigUint::from(1_u32);
    assert_eq!(two.modpow(&q, &p), p_minus_one);
    assert_eq!(two.modpow(&p_minus_one, &p), BigUint::from(1_u32));
}

#[test]
fn mse_peer_public_key_validation_rejects_all_degenerate_subgroup_elements() {
    let p = BigUint::from_bytes_be(&MSE_DH_PRIME);
    let one = BigUint::from(1_u32);

    let rejected = [
        BigUint::from(0_u32),
        one.clone(),
        &p - &one,
        p.clone(),
        &p + &one,
        &p + BigUint::from(2_u32),
    ];
    for bad in &rejected {
        assert!(
            validate_peer_public_key(&to_96_be(bad)).is_err(),
            "degenerate DH public key {bad} must be rejected"
        );
    }
    assert!(
        validate_peer_public_key(&[0xFF_u8; DH_KEY_LEN]).is_err(),
        "2^768 - 1 (> P) must be rejected"
    );

    for good in [BigUint::from(2_u32), &p - BigUint::from(2_u32)] {
        assert!(
            validate_peer_public_key(&to_96_be(&good)).is_ok(),
            "boundary DH public key {good} must be accepted"
        );
    }
}
