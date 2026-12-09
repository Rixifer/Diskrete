use std::collections::BTreeMap;

use bt_sim::{DeterministicRng, SimRng};

use super::*;

#[test]
fn integers_and_canonical_bounds() {
    let limits = DecodeLimits::default();

    for mode in [DecodeMode::LenientV1, DecodeMode::StrictCanonical] {
        assert_eq!(
            decode(b"i0e", mode, limits)
                .ok()
                .and_then(|d| d.root().as_int()),
            Some(0)
        );
        assert_eq!(
            decode(b"i9223372036854775807e", mode, limits)
                .ok()
                .and_then(|d| d.root().as_int()),
            Some(i64::MAX)
        );
        assert_eq!(
            decode(b"i-9223372036854775808e", mode, limits)
                .ok()
                .and_then(|d| d.root().as_int()),
            Some(i64::MIN)
        );
        assert_eq!(
            decode(b"i-9223372036854775807e", mode, limits)
                .ok()
                .and_then(|d| d.root().as_int()),
            Some(i64::MIN.saturating_add(1))
        );

        // Non-canonical integers MUST be rejected
        assert_eq!(
            decode(b"i-0e", mode, limits),
            Err(BencodeError::NonCanonicalInteger)
        );
        assert_eq!(
            decode(b"i01e", mode, limits),
            Err(BencodeError::NonCanonicalInteger)
        );
        assert_eq!(
            decode(b"i-01e", mode, limits),
            Err(BencodeError::NonCanonicalInteger)
        );
        assert_eq!(
            decode(b"i00e", mode, limits),
            Err(BencodeError::NonCanonicalInteger)
        );

        // Overflow MUST hard-error, NEVER return 0!
        assert_eq!(
            decode(b"i9223372036854775808e", mode, limits),
            Err(BencodeError::IntegerOverflow)
        );
        assert_eq!(
            decode(b"i-9223372036854775809e", mode, limits),
            Err(BencodeError::IntegerOverflow)
        );
        assert_eq!(
            decode(b"i18446744073709551615e", mode, limits),
            Err(BencodeError::IntegerOverflow)
        );

        // Invalid syntax / EOF cases
        assert!(matches!(
            decode(b"ie", mode, limits),
            Err(BencodeError::InvalidSyntax { .. })
        ));
        assert!(matches!(
            decode(b"i-e", mode, limits),
            Err(BencodeError::InvalidSyntax { .. })
        ));
        assert!(matches!(
            decode(b"i35412-5633e", mode, limits),
            Err(BencodeError::InvalidSyntax { .. })
        ));
        assert!(matches!(
            decode(b"i92337203t854775807e", mode, limits),
            Err(BencodeError::InvalidSyntax { .. })
        ));
        assert_eq!(
            decode(b"i-", mode, limits),
            Err(BencodeError::UnexpectedEof)
        );
        assert_eq!(decode(b"i", mode, limits), Err(BencodeError::UnexpectedEof));
        assert_eq!(
            decode(b"i10", mode, limits),
            Err(BencodeError::UnexpectedEof)
        );
    }
}

#[test]
fn strings_and_non_nul_terminated_slices() {
    let limits = DecodeLimits::default();

    for mode in [DecodeMode::LenientV1, DecodeMode::StrictCanonical] {
        assert_eq!(
            decode(b"0:", mode, limits)
                .ok()
                .and_then(|d| d.root().as_bytes()),
            Some(b"".as_slice())
        );
        assert_eq!(
            decode(b"06:foobar", mode, limits),
            Err(BencodeError::NonCanonicalStringLength)
        );
        assert_eq!(
            decode(b"00:", mode, limits),
            Err(BencodeError::NonCanonicalStringLength)
        );
        assert!(matches!(
            decode(b"-10:foobar", mode, limits),
            Err(BencodeError::InvalidSyntax { .. })
        ));
        assert_eq!(
            decode(b"18446744073709551615:foobar", mode, limits),
            Err(BencodeError::IntegerOverflow)
        );
        assert_eq!(
            decode(b"100000000:x", mode, limits),
            Err(BencodeError::UnexpectedEof)
        );
        // Non-NUL-terminated 2-byte slice `{'5', '5'}` (Miri/ASan boundary)
        assert_eq!(
            decode(b"55", mode, limits),
            Err(BencodeError::UnexpectedEof)
        );
        assert_eq!(decode(b"", mode, limits), Err(BencodeError::UnexpectedEof));
        assert!(matches!(
            decode(b"e", mode, limits),
            Err(BencodeError::InvalidSyntax { .. })
        ));
        assert!(matches!(
            decode(b"df00:", mode, limits),
            Err(BencodeError::InvalidSyntax { .. })
        ));
        assert!(matches!(
            decode(b"di5e1:ae", mode, limits),
            Err(BencodeError::InvalidSyntax { .. })
        ));
        assert!(matches!(
            decode(b"d1:ai1e1:be", mode, limits),
            Err(BencodeError::InvalidSyntax { .. })
        ));
        assert_eq!(
            decode(b"d1000:", mode, limits),
            Err(BencodeError::UnexpectedEof)
        );
        assert_eq!(
            decode(b"d1000", mode, limits),
            Err(BencodeError::UnexpectedEof)
        );
    }
}

#[test]
fn dict_ordering_duplicates_nul_keys_and_trailing_bytes() {
    let limits = DecodeLimits::default();

    // Embedded NUL binary dict key: d3:a\0bi1ee
    let Ok(nul_doc) = decode(b"d3:a\0bi1ee", DecodeMode::StrictCanonical, limits) else {
        panic!("NUL key dict should decode");
    };
    let Some(dict) = nul_doc.root().as_dict() else {
        panic!("root should be dict");
    };
    assert_eq!(dict.get_int(b"a\0b"), Some(1));
    assert_eq!(dict.get_int(b"a"), None);

    // Unsorted keys: rejected in StrictCanonical, tolerated in LenientV1
    for bad in [
        b"d2:abi1e2:aai2ee".as_slice(),
        b"d2:bai1e2:aai2ee".as_slice(),
        b"d2:aai1e1:ai2ee".as_slice(),
    ] {
        assert_eq!(
            decode(bad, DecodeMode::StrictCanonical, limits),
            Err(BencodeError::UnsortedDictKeys)
        );
        let Ok(lenient) = decode(bad, DecodeMode::LenientV1, limits) else {
            panic!("lenient v1 should tolerate unsorted keys");
        };
        assert!(lenient.has_unsorted_keys());
        assert!(!lenient.is_canonical());
    }

    // Duplicate keys: rejected in StrictCanonical, tolerated in LenientV1
    let dup = b"d2:aai1e2:aai2ee";
    assert_eq!(
        decode(dup, DecodeMode::StrictCanonical, limits),
        Err(BencodeError::DuplicateDictKey)
    );
    let Ok(lenient_dup) = decode(dup, DecodeMode::LenientV1, limits) else {
        panic!("lenient v1 should tolerate duplicate keys");
    };
    assert!(lenient_dup.has_duplicate_keys());
    assert!(!lenient_dup.is_canonical());

    // Trailing garbage bytes MUST be rejected in both modes
    assert_eq!(
        decode(b"i42eJUNK", DecodeMode::StrictCanonical, limits),
        Err(BencodeError::TrailingBytes)
    );
    assert_eq!(
        decode(b"i42eJUNK", DecodeMode::LenientV1, limits),
        Err(BencodeError::TrailingBytes)
    );
    // decode_prefix allows caller-managed trailing bytes (e.g., BEP 9 header + piece bytes)
    let Ok((prefix_doc, consumed)) =
        decode_prefix(b"d1:ai1eePAYLOAD", DecodeMode::StrictCanonical, limits)
    else {
        panic!("decode_prefix should succeed");
    };
    assert_eq!(consumed, 8);
    assert_eq!(
        prefix_doc.root().as_dict().and_then(|d| d.get_int(b"a")),
        Some(1)
    );
}

#[test]
fn limits_and_data_section() {
    // Depth limit: 1024 nested lists rejected cleanly without stack overflow
    let mut deep = vec![b'l'; 1024];
    deep.extend(vec![b'e'; 1024]);
    assert_eq!(
        decode(&deep, DecodeMode::StrictCanonical, DecodeLimits::default()),
        Err(BencodeError::DepthLimitExceeded { limit: 64 })
    );
    assert_eq!(
        decode(&deep, DecodeMode::StrictCanonical, DecodeLimits::dht()),
        Err(BencodeError::DepthLimitExceeded { limit: 16 })
    );

    // Exact depth = 64 succeeds
    let mut depth64 = vec![b'l'; 64];
    depth64.extend(vec![b'e'; 64]);
    assert!(
        decode(
            &depth64,
            DecodeMode::StrictCanonical,
            DecodeLimits::default()
        )
        .is_ok()
    );

    // Token limit: 5119 empty strings vs limit 1000
    let mut many = Vec::with_capacity(10_240);
    many.push(b'l');
    for _ in 0..5119 {
        many.extend_from_slice(b"0:");
    }
    many.push(b'e');
    assert_eq!(
        decode(
            &many,
            DecodeMode::StrictCanonical,
            DecodeLimits::default().with_max_tokens(1000)
        ),
        Err(BencodeError::TokenLimitExceeded { limit: 1000 })
    );

    // Byte limit
    assert_eq!(
        decode(
            b"5:hello",
            DecodeMode::StrictCanonical,
            DecodeLimits::default().with_max_bytes(4)
        ),
        Err(BencodeError::InputTooLarge { limit: 4 })
    );

    // Exact raw `data_section()` span preservation (non-canonical outer dict keeps exact inner bytes)
    let raw = b"d1:zd1:bi2e1:ai1ee1:ai9ee";
    let Ok(doc) = decode(raw, DecodeMode::LenientV1, DecodeLimits::default()) else {
        panic!("lenient v1 decode should succeed");
    };
    let Some(root) = doc.root().as_dict() else {
        panic!("root should be dict");
    };
    let Some(z) = root.get(b"z") else {
        panic!("key z should exist");
    };
    assert_eq!(z.data_section(), b"d1:bi2e1:ai1ee");
    assert_eq!(z.span(), 4..18);
    assert!(z.validate_strict_canonical().is_err());
}

#[test]
fn canonical_encoder_roundtrip_and_deterministic_prng_fuzz() {
    let mut map = BTreeMap::new();
    map.insert(b"z_key".to_vec(), BencodeValue::Int(i64::MIN));
    map.insert(
        b"a\0key".to_vec(),
        BencodeValue::Bytes(b"\x00\xffhello".to_vec()),
    );
    map.insert(
        b"list".to_vec(),
        BencodeValue::List(vec![BencodeValue::Int(0), BencodeValue::from_utf8("ok")]),
    );
    let val = BencodeValue::Dict(map);
    let encoded = val.to_bencode();
    let Ok(doc) = decode(
        &encoded,
        DecodeMode::StrictCanonical,
        DecodeLimits::default(),
    ) else {
        panic!("encoded value must decode");
    };
    assert_eq!(doc.root().to_owned_value(), val);
    assert_eq!(doc.root().data_section(), encoded.as_slice());

    // Verify encode_dict sorts keys canonically
    let mut dict_buf = Vec::new();
    let v1 = BencodeValue::Int(1);
    let v2 = BencodeValue::Int(2);
    encode_dict(
        [(b"b".as_slice(), &v2), (b"a".as_slice(), &v1)],
        &mut dict_buf,
    );
    assert_eq!(dict_buf, b"d1:ai1e1:bi2ee");

    // Deterministic PRNG fuzz-stress test (`bt-sim::SimRng`) across random mutated & arbitrary buffers
    let mut rng = SimRng::from_seed(0xB3EC_0DE5_2026_0001);
    let mut buf = Vec::new();
    let limits = DecodeLimits::new(16, 4096, 8192);

    for iter in 0..25_000_u32 {
        buf.clear();
        if iter.rem_euclid(3) == 0 {
            buf.extend_from_slice(&encoded);
            let mutations = rng.next_u32().rem_euclid(5).saturating_add(1);
            for _ in 0..mutations {
                if !buf.is_empty() {
                    let idx = usize::try_from(rng.gen_range_u64(buf.len() as u64)).unwrap_or(0);
                    if let Some(slot) = buf.get_mut(idx) {
                        *slot = (rng.next_u32() & 0xff) as u8;
                    }
                }
            }
        } else {
            let len = usize::try_from(rng.gen_range_u64(128)).unwrap_or(0);
            buf.resize(len, 0);
            rng.fill_bytes(&mut buf);
        }

        if let Ok(strict_doc) = decode(&buf, DecodeMode::StrictCanonical, limits) {
            let reencoded = encode_value(&strict_doc.root().to_owned_value());
            assert_eq!(reencoded, buf);
        }
        let _ = decode(&buf, DecodeMode::LenientV1, limits);
    }
}
