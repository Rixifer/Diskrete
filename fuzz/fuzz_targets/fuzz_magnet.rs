#![no_main]
#![forbid(unsafe_code)]

use bt_metainfo::{make_magnet_uri, parse_magnet_uri};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(uri) = core::str::from_utf8(data)
        && let Ok(parsed) = parse_magnet_uri(uri)
    {
        let rendered = make_magnet_uri(&parsed);
        assert_eq!(parse_magnet_uri(&rendered), Ok(parsed));
    }
});
