#![no_main]
#![forbid(unsafe_code)]

use bt_bencode::{DecodeLimits, DecodeMode, decode, encode_value};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let strict_limits = DecodeLimits::dht();
    let default_limits = DecodeLimits::default();

    if let Ok(doc) = decode(data, DecodeMode::StrictCanonical, strict_limits) {
        let reencoded = encode_value(&doc.root().to_owned_value());
        assert_eq!(reencoded, data);
    }
    let _ = decode(data, DecodeMode::LenientV1, default_limits);
});
