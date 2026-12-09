#![no_main]
#![forbid(unsafe_code)]

use bt_metainfo::{parse_info_bytes, parse_torrent};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(meta) = parse_torrent(data) {
        let from_info = parse_info_bytes(&meta.raw_info_bytes);
        if let Ok(bep9_meta) = from_info {
            assert_eq!(meta.info_hashes, bep9_meta.info_hashes);
            assert_eq!(meta.files, bep9_meta.files);
        }
    }
    let _ = parse_info_bytes(data);
});
