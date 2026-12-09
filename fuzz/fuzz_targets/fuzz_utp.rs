#![no_main]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bt_utp::{
    PacketType, SelectiveAck, StandardUtpMux, UTP_VERSION, UtpConfig, UtpHeader, UtpMux, UtpPacket,
    encode_packet_into,
};
use libfuzzer_sys::fuzz_target;

fn pump_between_muxes(
    client: &mut StandardUtpMux,
    client_addr: SocketAddr,
    server: &mut StandardUtpMux,
    server_addr: SocketAddr,
    now_us: u64,
) {
    while let Some(dgram) = client.poll_outbound() {
        let _ = server.on_udp_packet(client_addr, &dgram.payload, now_us);
    }
    while let Some(dgram) = server.poll_outbound() {
        let _ = client.on_udp_packet(server_addr, &dgram.payload, now_us);
    }
}

fuzz_target!(|data: &[u8]| {
    // 1. Direct untrusted packet, extension chain, and SACK bitmask decoding.
    if let Ok(pkt) = UtpPacket::decode(data) {
        let mut reencoded = Vec::new();
        if encode_packet_into(
            &pkt.header,
            pkt.sack.as_ref(),
            pkt.close_reason,
            0,
            pkt.payload,
            &mut reencoded,
        )
        .is_ok()
            && let Ok(rt) = UtpPacket::decode(&reencoded)
        {
            assert_eq!(rt.header.packet_type, pkt.header.packet_type);
            assert_eq!(rt.header.connection_id, pkt.header.connection_id);
            assert_eq!(rt.header.seq_nr, pkt.header.seq_nr);
            assert_eq!(rt.header.ack_nr, pkt.header.ack_nr);
            assert_eq!(rt.sack, pkt.sack);
            assert_eq!(rt.close_reason, pkt.close_reason);
            assert_eq!(rt.payload, pkt.payload);
        }
    }

    // 2. Standalone SACK bitmask wire bounds & query safety.
    if let Ok(sack) = SelectiveAck::from_wire(data) {
        let _ = sack.is_seq_acked(0xFFF0, 0x0010);
        let _ = sack.count_ones();
    }

    // 3. Hostile datagram stream fed into `StandardUtpMux` with per-IP SYN ratelimit enabled.
    let mut mux = StandardUtpMux::new(UtpConfig {
        rng_seed: Some(0xFACE_B00C),
        syn_cookie_secret: Some([0x5A_u8; 32]),
        enforce_per_ip_syn_ratelimit: true,
        ..UtpConfig::default()
    });
    let peer_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 51413);
    let peer_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        51413,
    );

    if let Ok(cid) = mux.connect(peer_v4, 1_000) {
        let _ = mux.on_udp_packet(peer_v4, data, 20_000);
        if data.len() > 24 {
            let split = usize::from(*data.first().unwrap_or(&20))
                .max(1)
                .min(data.len());
            if let Some(part1) = data.get(..split) {
                let _ = mux.on_udp_packet(peer_v4, part1, 35_000);
            }
            if let Some(part2) = data.get(split..) {
                let _ = mux.on_udp_packet(peer_v6, part2, 50_000);
            }
        }
        let _ = mux.on_tick(80_000);
        let _ = mux.send(cid, data, 81_000);
        let mut out = [0_u8; 512];
        let _ = mux.recv(cid, &mut out);
        while mux.poll_outbound().is_some() {}
    }

    // 4. Full completed SYN -> SYN-ACK -> ACK/DATA handshake between client & server muxes
    //    (exercising post-handshake established state with fuzz payload & follow-up datagrams).
    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)), 40000);
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22)), 50000);
    let mut client = StandardUtpMux::new(UtpConfig {
        rng_seed: Some(0x1111_2222),
        syn_cookie_secret: Some([0x33_u8; 32]),
        enforce_per_ip_syn_ratelimit: true,
        ..UtpConfig::default()
    });
    let mut server = StandardUtpMux::new(UtpConfig {
        rng_seed: Some(0x4444_5555),
        syn_cookie_secret: Some([0x66_u8; 32]),
        enforce_per_ip_syn_ratelimit: true,
        ..UtpConfig::default()
    });
    if let Ok(c_cid) = client.connect(server_addr, 10_000) {
        pump_between_muxes(&mut client, client_addr, &mut server, server_addr, 25_000);
        let payload = data.get(..data.len().min(1024)).unwrap_or(data);
        let _ = client.send(c_cid, payload, 40_000);
        pump_between_muxes(&mut client, client_addr, &mut server, server_addr, 55_000);
        let _ = server.on_udp_packet(client_addr, data, 70_000);
        let _ = client.on_udp_packet(server_addr, data, 70_000);
        let _ = server.on_tick(100_000);
        let _ = client.on_tick(100_000);
        while server.poll_outbound().is_some() {}
        while client.poll_outbound().is_some() {}
    }

    // 5. Stateless SYN-cookie handshake path (`max_unconfirmed_inbound = 0`).
    let mut cookie_server = StandardUtpMux::new(UtpConfig {
        rng_seed: Some(0x7777_8888),
        syn_cookie_secret: Some([0x99_u8; 32]),
        max_unconfirmed_inbound: 0,
        enforce_per_ip_syn_ratelimit: true,
        ..UtpConfig::default()
    });
    let syn_hdr = UtpHeader {
        packet_type: PacketType::Syn,
        version: UTP_VERSION,
        extension: 0,
        connection_id: 1234,
        timestamp_us: 100,
        timestamp_diff_us: 0,
        wnd_size: 65_536,
        seq_nr: 1,
        ack_nr: 0,
    };
    let mut syn_pkt = Vec::new();
    if encode_packet_into(&syn_hdr, None, None, 0, &[], &mut syn_pkt).is_ok() {
        let _ = cookie_server.on_udp_packet(client_addr, &syn_pkt, 20_000);
        if let Some(syn_ack) = cookie_server.poll_outbound()
            && let Ok(parsed) = UtpPacket::decode(&syn_ack.payload)
        {
            let data_hdr = UtpHeader {
                packet_type: PacketType::Data,
                version: UTP_VERSION,
                extension: 0,
                connection_id: 1235,
                timestamp_us: 200,
                timestamp_diff_us: 0,
                wnd_size: 65_536,
                seq_nr: 2,
                ack_nr: parsed.header.seq_nr,
            };
            let mut data_pkt = Vec::new();
            let app = if data.is_empty() {
                b"hi".as_slice()
            } else {
                data.get(..data.len().min(512)).unwrap_or(data)
            };
            if encode_packet_into(&data_hdr, None, None, 0, app, &mut data_pkt).is_ok() {
                let _ = cookie_server.on_udp_packet(client_addr, &data_pkt, 35_000);
                let _ = cookie_server.on_udp_packet(client_addr, data, 50_000);
                while cookie_server.poll_outbound().is_some() {}
            }
        }
    }
});
