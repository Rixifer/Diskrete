//! Wire-level regression: a configured `announce_ip` must never reach a
//! tracker as `&ip=` through a proxy compartment, and must keep reaching it under
//! VPN-interface / clearnet compartments.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use bt_bencode::BencodeValue;
use bt_metainfo::{InfoHashV1, PeerId};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, NetTransport, PrivacyPolicy, ProxyKind,
    ProxyUdpMode, SimNetHarness, StrictTlsConfig, TransportListener, TransportStream,
};
use bt_sim::SimClock;
use bt_tracker::{
    AnnounceRequest, CompartmentTrackerClient, TrackerBackend, TrackerClientConfig, TrackerEvent,
};

const REAL_IP: &str = "198.51.100.77";
const TRACKER_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 70);
const PROXY_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 20);
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const TRACKER_URL: &str = "http://203.0.113.70:8080/announce";

fn empty_tls() -> StrictTlsConfig {
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    tls
}

fn clearnet() -> CompartmentPolicy {
    CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    }
}

fn sample_req(is_private: bool) -> AnnounceRequest {
    AnnounceRequest {
        info_hash: InfoHashV1([0x42_u8; 20]),
        peer_id: PeerId(*b"-DK0300-123456789012"),
        port: 51413,
        uploaded: 0,
        downloaded: 0,
        left: 16384,
        event: TrackerEvent::Started,
        compact: true,
        numwant: 50,
        is_private,
    }
}

fn announce_ok_response() -> Vec<u8> {
    let mut d = BTreeMap::new();
    d.insert(b"interval".to_vec(), BencodeValue::Int(900));
    d.insert(b"peers".to_vec(), BencodeValue::Bytes(Vec::new()));
    let body = bt_bencode::encode_value(&BencodeValue::Dict(d));
    let mut resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    resp.extend_from_slice(&body);
    resp
}

/// Reads one HTTP request head and returns its request line.
async fn read_request_line(stream: &mut dyn TransportStream) -> Option<String> {
    let mut raw = Vec::new();
    let mut tmp = [0_u8; 2048];
    loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = core::str::from_utf8(raw.get(..pos)?).ok()?;
            return head.split("\r\n").next().map(str::to_owned);
        }
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(tmp.get(..n)?);
    }
}

async fn write_all(stream: &mut dyn TransportStream, data: &[u8]) {
    let mut rest = data;
    while !rest.is_empty() {
        let Ok(n) = stream.write(rest).await else {
            return;
        };
        if n == 0 {
            return;
        }
        rest = rest.get(n..).unwrap_or(&[]);
    }
    let _ = stream.flush().await;
}

/// Tracker (or the tracker as seen through an HTTP CONNECT proxy): records every request line.
/// With `expect_connect`, the first request on each connection must be a `CONNECT` for the
/// tracker, which is acknowledged before the tunnelled announce is read.
async fn run_capturing_tracker(
    mut listener: Box<dyn TransportListener>,
    captured: Arc<Mutex<Vec<String>>>,
    expect_connect: bool,
) {
    while let Ok((mut stream, _)) = listener.accept().await {
        if expect_connect {
            let Some(connect_line) = read_request_line(&mut *stream).await else {
                continue;
            };
            captured
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(connect_line);
            write_all(&mut *stream, b"HTTP/1.1 200 Connection established\r\n\r\n").await;
        }
        let Some(line) = read_request_line(&mut *stream).await else {
            continue;
        };
        captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(line);
        write_all(&mut *stream, &announce_ok_response()).await;
        let _ = stream.shutdown().await;
    }
}

fn captured_lines(captured: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    captured
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn tracker_client(
    transport: Arc<dyn NetTransport>,
    privacy: PrivacyPolicy,
) -> CompartmentTrackerClient {
    CompartmentTrackerClient::new(transport, empty_tls(), privacy, Arc::new(SimClock::new()))
        .with_config(TrackerClientConfig {
            announce_ip: Some(REAL_IP.to_owned()),
            ..TrackerClientConfig::default()
        })
}

fn open_privacy() -> PrivacyPolicy {
    PrivacyPolicy {
        stealth_mode: false,
        ..PrivacyPolicy::default()
    }
}

#[tokio::test]
async fn announce_ip_never_reaches_the_tracker_through_an_http_connect_proxy() {
    let harness = SimNetHarness::new(0x0219_0301);
    harness.add_interface("cli", vec![IpAddr::V4(CLIENT_IP)]);
    harness.add_interface("proxy", vec![IpAddr::V4(PROXY_IP)]);

    let proxy_tr = harness.transport(clearnet(), "proxy", empty_tls());
    let Ok(proxy_listener) = proxy_tr.listen_tcp(3128).await else {
        panic!("proxy listener must bind");
    };
    let captured = Arc::new(Mutex::new(Vec::new()));
    let server = tokio::spawn(run_capturing_tracker(
        proxy_listener,
        Arc::clone(&captured),
        true,
    ));

    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Proxy {
            kind: ProxyKind::HttpConnect,
            host: PROXY_IP.to_string(),
            port: 3128,
            auth: None,
            proxy_hostnames: false,
            udp_mode: ProxyUdpMode::Disabled,
            bind_interface: None,
        },
        "cli",
        empty_tls(),
    ));
    // Stealth mode is OFF: the proxy compartment alone must suppress `&ip=`.
    let client = tracker_client(transport, open_privacy());

    for is_private in [false, true] {
        let res = client.announce(TRACKER_URL, sample_req(is_private)).await;
        assert!(
            res.is_ok(),
            "announce through the proxy must succeed: {res:?}"
        );
    }
    server.abort();

    let lines = captured_lines(&captured);
    let announces: Vec<&String> = lines.iter().filter(|l| l.starts_with("GET ")).collect();
    assert_eq!(
        announces.len(),
        2,
        "both announces must be captured: {lines:?}"
    );
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("CONNECT ")).count(),
        2,
        "every announce must be tunnelled: {lines:?}"
    );
    for line in announces {
        assert!(line.contains("info_hash="), "{line}");
        assert!(
            !line.contains("&ip=") && !line.contains("?ip=") && !line.contains(REAL_IP),
            "proxy announce leaked the configured address: {line}"
        );
        assert!(!line.contains("ipv4=") && !line.contains("ipv6="), "{line}");
    }
}

#[tokio::test]
async fn announce_ip_behaviour_is_unchanged_under_vpn_interface_and_clearnet() {
    let harness = SimNetHarness::new(0x0219_0302);
    harness.add_interface("cli", vec![IpAddr::V4(CLIENT_IP)]);
    harness.add_interface("trk", vec![IpAddr::V4(TRACKER_IP)]);

    let trk_tr = harness.transport(clearnet(), "trk", empty_tls());
    let Ok(trk_listener) = trk_tr.listen_tcp(8080).await else {
        panic!("tracker listener must bind");
    };
    let captured = Arc::new(Mutex::new(Vec::new()));
    let server = tokio::spawn(run_capturing_tracker(
        trk_listener,
        Arc::clone(&captured),
        false,
    ));

    let vpn = CompartmentPolicy::VpnInterface {
        if_name: "cli".to_owned(),
        address_family: AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };

    for policy in [vpn, clearnet()] {
        let before = captured_lines(&captured).len();
        let transport: Arc<dyn NetTransport> =
            Arc::new(harness.transport(policy.clone(), "cli", empty_tls()));

        // Stealth mode off: the configured address is announced.
        let client = tracker_client(Arc::clone(&transport), open_privacy());
        let res = client.announce(TRACKER_URL, sample_req(true)).await;
        assert!(res.is_ok(), "{policy:?}: announce must succeed: {res:?}");

        // Stealth mode on: suppresses `&ip=` on public torrents while preserving `private=1`.
        let stealth_client = tracker_client(
            transport,
            PrivacyPolicy {
                stealth_mode: true,
                ..PrivacyPolicy::default()
            },
        );
        let res_pub = stealth_client
            .announce(TRACKER_URL, sample_req(false))
            .await;
        assert!(
            res_pub.is_ok(),
            "{policy:?}: stealth public announce must succeed: {res_pub:?}"
        );
        let res_priv = stealth_client.announce(TRACKER_URL, sample_req(true)).await;
        assert!(
            res_priv.is_ok(),
            "{policy:?}: stealth private announce must succeed: {res_priv:?}"
        );

        let lines = captured_lines(&captured);
        let Some([open_line, stealth_pub_line, stealth_priv_line]) = lines.get(before..) else {
            panic!("{policy:?}: expected exactly three captured announces, got {lines:?}");
        };
        assert!(
            open_line.contains(&format!("&ip={REAL_IP}")),
            "{policy:?}: configured &ip= must still be sent: {open_line}"
        );
        assert!(
            !stealth_pub_line.contains("&ip=") && !stealth_pub_line.contains(REAL_IP),
            "{policy:?}: stealth mode must suppress &ip= on public torrents: {stealth_pub_line}"
        );
        assert!(
            stealth_priv_line.contains(&format!("&ip={REAL_IP}")),
            "{policy:?}: stealth mode must preserve &ip= on private=1 torrents: {stealth_priv_line}"
        );
    }
    server.abort();
}
