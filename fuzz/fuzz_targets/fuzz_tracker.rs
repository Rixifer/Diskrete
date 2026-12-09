#![no_main]
#![forbid(unsafe_code)]

use bt_tracker::{
    TrackerUrlPolicy, decode_http_scrape_body, decode_udp_announce_request,
    decode_udp_announce_response, decode_udp_connect_request, decode_udp_connect_response,
    decode_udp_scrape_response, derive_scrape_url, parse_http_tracker_response,
    validate_redirect_url, validate_tracker_url,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. Bencode HTTP announce & scrape decoders (bounded 1 MiB cap, hostile peer shapes).
    let _ = parse_http_tracker_response(data);
    let _ = decode_http_scrape_body(data);

    // 2. URL, SSRF, IDNA, pre-baked query arg, and HTTP 30x redirect validators.
    let url_policy = TrackerUrlPolicy::default();
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = validate_tracker_url(text, &url_policy);
        let _ = derive_scrape_url(text);
        if let Ok(base) = validate_tracker_url("https://tracker.example/announce", &url_policy) {
            let _ = validate_redirect_url(&base, text, &url_policy);
        }
    }

    // 3. BEP 15 UDP tracker requests/responses + BEP 41 URLData extension parser.
    let _ = decode_udp_connect_request(data);
    let _ = decode_udp_announce_request(data);

    let tx_id = match data.get(4..8) {
        Some(slice) => u32::from_be_bytes(slice.try_into().unwrap_or([0_u8; 4])),
        None => 0,
    };
    let _ = decode_udp_connect_response(data, tx_id);
    let _ = decode_udp_announce_response(data, tx_id, false);
    let _ = decode_udp_announce_response(data, tx_id, true);
    let count = data.first().map_or(0_usize, |&b| usize::from(b % 16));
    let _ = decode_udp_scrape_response(data, tx_id, count);
});
