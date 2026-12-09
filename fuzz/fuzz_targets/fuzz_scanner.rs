#![no_main]
#![forbid(unsafe_code)]

use bt_core::scanner::{
    check_magic_extension_mismatch, classify_scanner_threat, detect_magic_kind,
    inspect_static_threats, is_motw_risky_extension, parse_clamav_threat, parse_defender_threat,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let header = data.get(..64.min(data.len())).unwrap_or(data);
    let _ = detect_magic_kind(header);

    for name in [
        "movie.mp4",
        "document.pdf",
        "archive.zip",
        "shortcut.lnk",
        "bookmark.url",
        "shell.scf",
        "sheet.xls",
        "setup.exe",
    ] {
        let _ = is_motw_risky_extension(name);
        let _ = check_magic_extension_mismatch(name, header);
        let _ = inspect_static_threats(name, data, u64::try_from(data.len()).unwrap_or(u64::MAX));
    }

    if let Ok(text) = core::str::from_utf8(data) {
        let _ = is_motw_risky_extension(text);
        let _ = check_magic_extension_mismatch(text, header);
        let _ = inspect_static_threats(text, data, u64::try_from(data.len()).unwrap_or(u64::MAX));

        if let Some(threat) = parse_defender_threat(text) {
            let _ = classify_scanner_threat(&threat);
        }
        if let Some(threat) = parse_clamav_threat(text) {
            let _ = classify_scanner_threat(&threat);
        }
        let _ = classify_scanner_threat(text);
    }
});
