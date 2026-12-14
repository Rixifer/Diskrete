#![no_main]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bt_net::dns::{
    decode_dns_response, decode_dns_response_for_query, encode_dns_query, parse_doh_endpoint,
    parse_dot_endpoint, try_resolve_ip_literal,
};
use bt_net::http::{
    ChunkedDecoder, read_http_response_incremental, resolve_http_redirect_url,
    validate_http_header, validate_http_request_target,
};
use bt_net::socks5::{decode_socks5_udp_datagram, read_socks5_reply_with_options};
use bt_net::tls::{
    extract_cert_spki_bytes, extract_cert_spki_sha256, extract_cert_validity_unix,
    parse_tls_server_name,
};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, NetError, PassiveExternalIpVoter,
    TransportStream,
};
use bt_sys::bsd_route::parse_bsd_route_messages;
use bt_sys::netlink::{parse_netlink_messages, parse_rtattrs};
use libfuzzer_sys::fuzz_target;

type FuzzBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Owns its bytes because `TransportStream` implementors must be `'static`.
struct MemStream {
    data: Arc<[u8]>,
    pos: usize,
}

impl MemStream {
    const fn new(data: Arc<[u8]>) -> Self {
        Self { data, pos: 0 }
    }
}

impl TransportStream for MemStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> FuzzBoxFuture<'a, Result<usize, NetError>> {
        let rem = self.data.len().saturating_sub(self.pos);
        let take = rem.min(buf.len());
        if let (Some(src), Some(dst)) = (
            self.data.get(self.pos..self.pos.saturating_add(take)),
            buf.get_mut(..take),
        ) {
            dst.copy_from_slice(src);
            self.pos = self.pos.saturating_add(take);
        }
        Box::pin(std::future::ready(Ok(take)))
    }

    fn write<'a>(&'a mut self, buf: &'a [u8]) -> FuzzBoxFuture<'a, Result<usize, NetError>> {
        Box::pin(std::future::ready(Ok(buf.len())))
    }

    fn flush(&mut self) -> FuzzBoxFuture<'_, Result<(), NetError>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn shutdown(&mut self) -> FuzzBoxFuture<'_, Result<(), NetError>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345))
    }

    fn peer_addr(&self) -> Result<SocketAddr, NetError> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80))
    }
}

fn poll_mem_future<T>(mut fut: Pin<&mut impl Future<Output = T>>) -> Option<T> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    for _ in 0..256 {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return Some(val),
            Poll::Pending => {}
        }
    }
    None
}

fuzz_target!(|data: &[u8]| {
    let bounded = data.get(..data.len().min(32 * 1024)).unwrap_or(data);

    // 1. RFC 1035 DNS wire decoder (extract tx_id from bytes 0..2 so header checks pass through).
    let tx_id = u16::from_be_bytes([
        bounded.first().copied().unwrap_or(0),
        bounded.get(1).copied().unwrap_or(0),
    ]);
    let _ = decode_dns_response(tx_id, bounded);
    let _ = decode_dns_response_for_query(tx_id, "tracker.example.com", 1, bounded);
    let _ = decode_dns_response_for_query(tx_id, "tracker.example.com", 28, bounded);

    // 2. SOCKS5 UDP datagram & TCP reply parsers.
    let relay = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 1080);
    let _ = decode_socks5_udp_datagram(bounded, relay, relay);
    let stream_bytes: Arc<[u8]> = Arc::from(bounded);
    for require_same in [false, true] {
        let mut s5_stream = MemStream::new(Arc::clone(&stream_bytes));
        let fut = read_socks5_reply_with_options(
            &mut s5_stream,
            relay.ip(),
            "proxy.example",
            require_same,
        );
        let mut pinned = std::pin::pin!(fut);
        let _ = poll_mem_future(pinned.as_mut());
    }

    // 3. HTTP/1.1 incremental response & Transfer-Encoding: chunked decoders.
    let mut dec_bulk = ChunkedDecoder::new(64 * 1024);
    let _ = dec_bulk.feed(bounded);
    let mut dec_inc = ChunkedDecoder::new(64 * 1024);
    for chunk in bounded.chunks(7) {
        if dec_inc.feed(chunk).is_err() || dec_inc.is_done() {
            break;
        }
    }
    for is_head in [false, true] {
        let mut http_stream = MemStream::new(Arc::clone(&stream_bytes));
        let fut = read_http_response_incremental(&mut http_stream, 16 * 1024, 64 * 1024, is_head);
        let mut pinned = std::pin::pin!(fut);
        let _ = poll_mem_future(pinned.as_mut());
    }

    // 4. DER X.509 SPKI & validity parser.
    let _ = extract_cert_spki_bytes(bounded);
    let _ = extract_cert_spki_sha256(bounded);
    let _ = extract_cert_validity_unix(bounded);

    // 5. Pure-Rust Linux NETLINK_ROUTE framing & rtattr parser (aligned + 1-byte shifted),
    // plus BSD/macOS PF_ROUTE routing message parser.
    let _ = parse_netlink_messages(bounded);
    let _ = parse_rtattrs(bounded);
    let _ = parse_bsd_route_messages(bounded);
    if let Some(unaligned) = bounded.get(1..) {
        let _ = parse_netlink_messages(unaligned);
        let _ = parse_bsd_route_messages(unaligned);
    }

    // 5b. Bounded passive external-IP quorum state machine under arbitrary peer/tracker inputs.
    let mut voter = PassiveExternalIpVoter::default();
    let vpn_policy = CompartmentPolicy::VpnInterface {
        if_name: "wg0".to_owned(),
        address_family: AddressFamilyPolicy::AutoFromInterface,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let clearnet_policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let mut now_ms = 10_000_u64;
    for chunk in bounded.chunks(8) {
        if let (Some(a0), Some(a1), Some(a2), Some(a3), Some(b0), Some(b1), Some(b2), Some(b3)) = (
            chunk.first().copied(),
            chunk.get(1).copied(),
            chunk.get(2).copied(),
            chunk.get(3).copied(),
            chunk.get(4).copied(),
            chunk.get(5).copied(),
            chunk.get(6).copied(),
            chunk.get(7).copied(),
        ) {
            let reporter = IpAddr::V4(Ipv4Addr::new(a0, a1, a2, a3));
            let claimed = IpAddr::V4(Ipv4Addr::new(b0, b1, b2, b3));
            voter.record_peer_vote(reporter, claimed, now_ms);
            now_ms = now_ms.saturating_add(1_000);
        }
    }
    if let Ok(text) = core::str::from_utf8(bounded) {
        voter.record_tracker_vote(text, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), now_ms);
    }
    let _ = voter.evaluate(&vpn_policy, &[], now_ms);
    let _ = voter.evaluate(&clearnet_policy, &[], now_ms);
    voter.clear();

    // 6. UTF-8 endpoint / redirect / HTTP header / DNS query encoders.
    if let Ok(text) = core::str::from_utf8(bounded) {
        let mut bootstrap = BTreeMap::new();
        bootstrap.insert(
            "dns.example".to_owned(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
        );
        let _ = parse_doh_endpoint(text, &bootstrap);
        let _ = parse_dot_endpoint(text, &bootstrap);
        let _ = try_resolve_ip_literal(text, AddressFamilyPolicy::AutoFromInterface);
        let _ = try_resolve_ip_literal(text, AddressFamilyPolicy::Ipv4Only);
        let _ = try_resolve_ip_literal(text, AddressFamilyPolicy::Ipv6Only);
        let _ = encode_dns_query(tx_id, text, 1);
        let _ = parse_tls_server_name(text);
        let _ = validate_http_request_target(text);
        let _ = validate_http_header(text, text);
        let _ = resolve_http_redirect_url("https://tracker.example.com/announce", text);
    }
});
