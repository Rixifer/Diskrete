#![no_main]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};

use bt_core::DeterministicRng;
use bt_core::nat_lsd::{
    LsdService, NatProtocol, decode_natpmp_map_response, decode_pcp_map_response,
    extract_ssdp_location, extract_upnp_control_url, infer_vpn_natpmp_gateway,
    validate_upnp_gateway_url,
};
use bt_metainfo::InfoHashV1;
use bt_net::{CompartmentPolicy, DnsPolicy};
use libfuzzer_sys::fuzz_target;

struct FuzzRng(u64);

impl DeterministicRng for FuzzRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fuzz_target!(|data: &[u8]| {
    // 1. PCP RFC 6887 MAP response decoder (fixed nonce + matching nonce slice from packet).
    let fixed_nonce = [0xA5_u8; 12];
    let _ = decode_pcp_map_response(data, &fixed_nonce, NatProtocol::Tcp);
    let _ = decode_pcp_map_response(data, &fixed_nonce, NatProtocol::Udp);
    if let Some(nonce_slice) = data.get(24..36)
        && let Ok(pkt_nonce) = <[u8; 12]>::try_from(nonce_slice)
    {
        let _ = decode_pcp_map_response(data, &pkt_nonce, NatProtocol::Tcp);
        let _ = decode_pcp_map_response(data, &pkt_nonce, NatProtocol::Udp);
    }

    // 2. NAT-PMP RFC 6886 response decoder.
    let _ = decode_natpmp_map_response(data, NatProtocol::Tcp);
    let _ = decode_natpmp_map_response(data, NatProtocol::Udp);

    // 3. BEP 14 LSD BT-SEARCH parser.
    let mut rng = FuzzRng(0x4C53_4431);
    let lsd = LsdService::new(true, &mut rng);
    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let _ = lsd.parse_announce_packet(&clearnet, data, |ih: &InfoHashV1| (ih.0[0] & 1) == 1);

    // 4. SSDP / UPnP XML & gateway URL validation (CallStranger / SSRF guards).
    if let Ok(text) = core::str::from_utf8(data) {
        let gw_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let _ = extract_ssdp_location(text);
        let _ = extract_upnp_control_url(text);
        let _ =
            validate_upnp_gateway_url(text, Some("http://192.168.1.1:5000/rootDesc.xml"), gw_ip);
        let _ = validate_upnp_gateway_url(text, None, gw_ip);
        if let Ok(ip) = text.parse::<IpAddr>() {
            let _ = infer_vpn_natpmp_gateway(ip);
        }
    }
});
