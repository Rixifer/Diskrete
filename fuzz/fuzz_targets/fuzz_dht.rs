#![no_main]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bt_dht::{
    DhtConfig, DhtEngine, DhtNodeId, KrpcBody, StandardDhtEngine, crc32c, decode_krpc_packet,
    encode_bep44_signable, encode_krpc_error, encode_krpc_query, encode_krpc_response,
    validate_bep44_value, verify_bep42_node_id, verify_bep44_mutable,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. KRPC hostile packet decoder + clean re-encode invariants.
    if let Ok(msg) = decode_krpc_packet(data) {
        match &msg.body {
            KrpcBody::Query(q) => {
                let re = encode_krpc_query(&msg.tid, q, msg.read_only, msg.version.as_deref());
                let _ = decode_krpc_packet(&re);
            }
            KrpcBody::Response(r) => {
                let re = encode_krpc_response(
                    &msg.tid,
                    r,
                    msg.external_ip,
                    msg.read_only,
                    msg.version.as_deref(),
                );
                let _ = decode_krpc_packet(&re);
            }
            KrpcBody::Error(e) => {
                let re = encode_krpc_error(&msg.tid, e.code, &e.message, msg.version.as_deref());
                let _ = decode_krpc_packet(&re);
            }
        }
    }

    // 2. BEP 42 CRC32C Castagnoli & node ID verification.
    let _ = crc32c(data);
    let remote_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    if let Some(id_slice) = data.get(..20)
        && let Ok(id_arr) = <[u8; 20]>::try_from(id_slice)
    {
        let _ = verify_bep42_node_id(DhtNodeId(id_arr), remote_ip);
    }

    // 3. BEP 44 item value, signable encoding & Ed25519 signature verifier.
    let _ = validate_bep44_value(data);
    let _ = encode_bep44_signable(b"salt", 1, data);
    if data.len() >= 96
        && let (Some(pk_s), Some(sig_s), Some(val_s)) =
            (data.get(..32), data.get(32..96), data.get(96..))
        && let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk_s), <[u8; 64]>::try_from(sig_s))
    {
        let _ = verify_bep44_mutable(&pk, b"", 1, val_s, &sig);
    }

    // 4. Full sans-I/O `DhtEngine::on_packet` & `on_tick` state machine fuzzing with
    //    DoS blocker and upload rate limiter active.
    let from_a = SocketAddr::new(remote_ip, 6881);
    let from_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 6881);
    let mut eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: true,
            dos_blocker_enabled: true,
            dos_max_packets_per_window: 4,
            upload_rate_limit_bytes_per_sec: Some(64 * 1024),
            ..DhtConfig::default()
        },
        0xF022,
        Some(remote_ip),
        0,
    );
    let _ = eng.on_packet(from_a, data, 100);
    // Burst packets across timestamps to exercise DoS window & upload token bucket.
    let chunk_size = (data.len() / 4).max(1);
    for (idx, chunk) in data.chunks(chunk_size).take(6).enumerate() {
        let ts = 110_u64.saturating_add(u64::try_from(idx).unwrap_or(0).saturating_mul(20));
        let peer = if idx % 2 == 0 { from_a } else { from_b };
        let _ = eng.on_packet(peer, chunk, ts);
    }
    let _ = eng.on_tick(2_500);
    let _ = eng.on_tick(65_000);
});
