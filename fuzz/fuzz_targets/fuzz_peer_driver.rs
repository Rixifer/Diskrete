#![no_main]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};

use bt_core::{PeerDriverConfig, PeerWireDriver};
use bt_metainfo::{InfoHashV1, PeerId};
use bt_wire::{MsePolicy, PeerHandshake, PeerMessage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let ih = InfoHashV1([0x11_u8; 20]);
    let local_hs = PeerHandshake::new(ih, PeerId([0x22_u8; 20]))
        .with_fast(true)
        .with_extended(true)
        .with_v2(true)
        .with_dht(true);
    let peer_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    // 1. Pre-metadata magnet PeerWireDriver + runtime on_metadata_known transition.
    let mut pre_cfg = PeerDriverConfig {
        mse_policy: MsePolicy::Preferred,
        metadata_known: false,
        num_pieces: 0,
        piece_length: 16_384,
        total_length: 0,
        is_private: false,
        ..PeerDriverConfig::default()
    };
    if let Ok(mut pre_drv) =
        PeerWireDriver::new_inbound(peer_ip, local_hs, &[ih], Some(ih), pre_cfg.clone(), 0)
    {
        let _ = pre_drv.bind_inbound_torrent(local_hs, 0, 16_384, 0, false, false);
        let half = data.len() / 2;
        let (part1, part2) = data.split_at(half);
        if pre_drv.on_bytes(part1, 100).is_ok() {
            let is_private = data.first().is_some_and(|b| (b & 1) == 1);
            let _ = pre_drv.on_metadata_known(64, 16_384, 64 * 16_384, is_private);
            let _ = pre_drv.on_bytes(part2, 200);
            let _ = pre_drv.on_tick(500);
            let _ = pre_drv.take_outbound();
        }
    }

    // 2. Post-metadata plaintext driver seeded with a valid remote handshake header so
    //    libFuzzer immediately exercises BEP 3/6/10/52 frame decoding & inbound_requests paths.
    pre_cfg.mse_policy = MsePolicy::Disabled;
    pre_cfg.metadata_known = true;
    pre_cfg.num_pieces = 64;
    pre_cfg.piece_length = 16_384;
    pre_cfg.total_length = 64 * 16_384;

    let remote_hs = PeerHandshake::new(ih, PeerId([0x33_u8; 20]))
        .with_fast(true)
        .with_extended(true)
        .with_v2(true);
    let mut framed_with_hs = Vec::with_capacity(68 + data.len());
    remote_hs.encode(&mut framed_with_hs);
    framed_with_hs.extend_from_slice(data);

    if let Ok(mut drv) =
        PeerWireDriver::new_inbound(peer_ip, local_hs, &[ih], Some(ih), pre_cfg.clone(), 0)
    {
        let _ = drv.set_am_choking(false);
        let _ = drv.on_bytes_in_place(&mut framed_with_hs, 100);
        let _ = drv.send_message(&PeerMessage::RejectRequest {
            index: 0,
            begin: 0,
            length: 16_384,
        });
        let _ = drv.set_am_choking(true);
        let _ = drv.on_tick(500);
        let _ = drv.take_outbound();
    }

    // 3. Fragmented byte-slice feeding on outbound MSE/plaintext driver.
    if let Some((&first, rest)) = data.split_first() {
        let step = usize::from(first % 69).saturating_add(1);
        let mut out_cfg = pre_cfg;
        out_cfg.mse_policy = if (first & 1) == 0 {
            MsePolicy::Preferred
        } else {
            MsePolicy::Disabled
        };
        if let Ok(mut drv) = PeerWireDriver::new_outbound(peer_ip, local_hs, out_cfg, 0) {
            for chunk in rest.chunks(step) {
                if drv.on_bytes(chunk, 100).is_err() {
                    break;
                }
            }
            let _ = drv.take_outbound();
        }
    }
});
