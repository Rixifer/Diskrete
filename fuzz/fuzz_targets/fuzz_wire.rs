#![no_main]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};

use bt_metainfo::{InfoHashV1, PeerId};
use bt_wire::{
    DEFAULT_MAX_FRAME_SIZE, DontHaveMsg, ExtendedHandshake, HolepunchMsg, MsePolicy, PeerHandshake,
    PeerWireCodec, PeerWireSession, PeerWireSessionConfig, StandardWireCodec, UploadOnlyMsg,
    UtMetadataMsg, UtPexMsg, WireRingBuffer,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = PeerHandshake::decode(data);

    let mut codec = StandardWireCodec::new(DEFAULT_MAX_FRAME_SIZE);
    let mut ring = WireRingBuffer::with_max_frame_size(DEFAULT_MAX_FRAME_SIZE);
    let mut decoded = Vec::new();
    let _ = ring.feed_and_decode(data, &mut codec, &mut decoded);

    for msg in &decoded {
        let mut reencoded = Vec::new();
        if codec.encode(msg, &mut reencoded).is_ok() {
            let mut verify_codec = StandardWireCodec::new(DEFAULT_MAX_FRAME_SIZE);
            if let Ok((Some(roundtrip), consumed)) = verify_codec.decode_next(&reencoded) {
                assert_eq!(consumed, reencoded.len());
                assert_eq!(&roundtrip, msg);
            }
        }
    }

    // Fragment across deterministic 1..=69 byte boundaries derived from input.
    if let Some((&first, rest)) = data.split_first() {
        let step = usize::from(first % 69).saturating_add(1);
        let mut chunk_codec = StandardWireCodec::new(DEFAULT_MAX_FRAME_SIZE);
        let mut chunk_ring = WireRingBuffer::with_max_frame_size(DEFAULT_MAX_FRAME_SIZE);
        let mut chunk_msgs = Vec::new();
        for piece in rest.chunks(step) {
            if chunk_ring
                .feed_and_decode(piece, &mut chunk_codec, &mut chunk_msgs)
                .is_err()
            {
                break;
            }
        }
    }

    // Exercise all extension parsers.
    let _ = ExtendedHandshake::decode(data);
    let _ = UtMetadataMsg::decode(data, 4 * 1024 * 1024);
    let _ = UtPexMsg::decode(data, 100);
    let _ = UploadOnlyMsg::decode(data);
    let _ = DontHaveMsg::decode(data);
    let _ = HolepunchMsg::decode(data);

    // Exercise full inbound session parsing in preferred mode.
    let ih = InfoHashV1([0x11_u8; 20]);
    let local_hs = PeerHandshake::new(ih, PeerId([0x22_u8; 20]))
        .with_fast(true)
        .with_extended(true)
        .with_dht(true);
    let cfg = PeerWireSessionConfig {
        mse_policy: MsePolicy::Preferred,
        num_pieces: 64,
        piece_length: 16_384,
        total_length: 64 * 16_384,
        ..PeerWireSessionConfig::default()
    };
    if let Ok(mut session) = PeerWireSession::new_inbound(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        local_hs,
        &[ih],
        Some(ih),
        cfg,
        0,
    ) {
        let _ = session.on_bytes(data, 100);
    }
});
