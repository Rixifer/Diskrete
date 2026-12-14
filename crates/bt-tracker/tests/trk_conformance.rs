//! Clean-Room Tracker Conformance Suite.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bt_bencode::BencodeValue;
use bt_metainfo::{InfoHashSet, InfoHashV1, InfoHashV2, PeerId};
use bt_net::{
    CompartmentPolicy, DISKRETE_BEP10_CLIENT_VERSION, DISKRETE_DHT_VERSION,
    DISKRETE_PEER_ID_PREFIX, DISKRETE_USER_AGENT, DnsPolicy, NetTransport, PrivacyPolicy,
    ProxyKind, ProxyUdpMode, SimNetHarness, StrictTlsConfig, TargetEndpoint, TransportDatagram,
    TransportListener, TransportStream, decode_socks5_udp_datagram, encode_socks5_udp_datagram,
    generate_peer_id_for_torrent,
};
use bt_sim::{Clock, SimClock, SimRng};
use bt_tracker::{
    AnnounceRequest, AnnounceRuntimeContext, CompartmentTrackerClient, HashSlot, ListenEndpoint,
    TrackerBackend, TrackerError, TrackerEvent, TrackerSwarmConfig, TrackerSwarmState,
    decode_udp_announce_request, decode_udp_connect_request, encode_udp_announce_response,
    encode_udp_connect_response, encode_udp_error_response, extract_raw_20byte_param,
};

fn empty_tls() -> StrictTlsConfig {
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    tls
}

fn sample_req(event: TrackerEvent, is_private: bool) -> AnnounceRequest {
    AnnounceRequest {
        info_hash: InfoHashV1([0x42_u8; 20]),
        peer_id: PeerId(*b"-DK0400-123456789012"),
        port: 51413,
        uploaded: 4096,
        downloaded: 8192,
        left: 16384,
        event,
        compact: true,
        numwant: 50,
        is_private,
    }
}

async fn yield_steps(n: usize) {
    for _ in 0..n {
        tokio::task::yield_now().await;
    }
}

#[derive(Clone, Debug)]
struct CapturedHttp {
    request_line: String,
    path_and_query: String,
    headers: Vec<(String, String)>,
}

type HttpScriptHandler = Arc<dyn Fn(&CapturedHttp) -> HttpScriptReply + Send + Sync>;

enum HttpScriptReply {
    Respond(Vec<u8>),
    StallForever,
}

async fn read_http_request(stream: &mut dyn TransportStream) -> Option<CapturedHttp> {
    let mut raw = Vec::new();
    let mut tmp = [0_u8; 2048];
    loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = core::str::from_utf8(raw.get(..pos)?).ok()?;
            let mut lines = head.split("\r\n");
            let req_line = lines.next()?.to_owned();
            let mut parts = req_line.split_whitespace();
            let _method = parts.next()?;
            let path = parts.next()?.to_owned();
            let mut headers = Vec::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    headers.push((k.trim().to_owned(), v.trim().to_owned()));
                }
            }
            return Some(CapturedHttp {
                request_line: req_line,
                path_and_query: path,
                headers,
            });
        }
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        if let Some(s) = tmp.get(..n) {
            raw.extend_from_slice(s);
        }
    }
}

async fn write_all_stream(stream: &mut dyn TransportStream, data: &[u8]) {
    let mut off = 0_usize;
    while off < data.len() {
        let Some(slice) = data.get(off..) else {
            break;
        };
        let Ok(n) = stream.write(slice).await else {
            break;
        };
        if n == 0 {
            break;
        }
        off = off.saturating_add(n);
    }
    let _ = stream.flush().await;
}

async fn run_scripted_http_server(
    mut listener: Box<dyn TransportListener>,
    captured: Arc<Mutex<Vec<CapturedHttp>>>,
    handler: HttpScriptHandler,
) {
    let mut stalled_streams: Vec<Box<dyn TransportStream>> = Vec::new();
    while let Ok((mut stream, _peer)) = listener.accept().await {
        let captured = Arc::clone(&captured);
        let handler = Arc::clone(&handler);
        let Some(req) = read_http_request(&mut *stream).await else {
            continue;
        };
        captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(req.clone());
        match handler(&req) {
            HttpScriptReply::Respond(bytes) => {
                write_all_stream(&mut *stream, &bytes).await;
                let _ = stream.shutdown().await;
            }
            HttpScriptReply::StallForever => {
                stalled_streams.push(stream);
            }
        }
    }
    let _ = stalled_streams;
}

fn http_ok_bencode(body: &[u8]) -> Vec<u8> {
    let mut resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    resp.extend_from_slice(body);
    resp
}

fn http_status_empty(code: u16, reason: &str) -> Vec<u8> {
    format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

fn http_redirect_302(location: &str) -> Vec<u8> {
    format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

fn bencode_announce_ok(
    interval: i64,
    peers_v4: &[SocketAddr],
    tracker_id: Option<&str>,
) -> Vec<u8> {
    let mut compact = Vec::new();
    for sa in peers_v4 {
        if let IpAddr::V4(v4) = sa.ip() {
            compact.extend_from_slice(&v4.octets());
            compact.extend_from_slice(&sa.port().to_be_bytes());
        }
    }
    let mut d = BTreeMap::new();
    d.insert(b"complete".to_vec(), BencodeValue::Int(12));
    d.insert(b"incomplete".to_vec(), BencodeValue::Int(4));
    d.insert(b"interval".to_vec(), BencodeValue::Int(interval));
    d.insert(b"peers".to_vec(), BencodeValue::Bytes(compact));
    if let Some(tid) = tracker_id {
        d.insert(b"tracker id".to_vec(), BencodeValue::from_utf8(tid));
    }
    bt_bencode::encode_value(&BencodeValue::Dict(d))
}

/// BEP 15 UDP tracker full state machine (`15 * 2^n` retransmit schedule,
/// 60s `connection_id` expiry, mismatched `transaction_id` drop, `action=3` errors,
/// IPv6 18-byte peers, BEP 41 `URLData`, truncated `<16`/`<20` rejection, and
/// `ProxyUdpSessionKey` isolation under SOCKS5 UDP).
#[tokio::test]
async fn trk_01_bep15_udp_tracker_retries_expiry_bep41_ipv6_and_truncation() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7001);
    let tls = empty_tls();

    let client_v4 = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2));
    let trk_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));
    let client_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 1, 0, 0, 0, 0, 2));
    let trk_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 1, 0, 0, 0, 0, 0x20));

    harness.add_interface("wan_c", vec![client_v4, client_v6]);
    harness.add_interface("wan_t", vec![trk_v4, trk_v6]);

    let trk_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wan_t",
        tls.clone(),
    );
    let Ok(srv_sock_v4) = trk_tr.bind_udp(6969).await else {
        panic!("UDP v4 tracker bind failed");
    };
    let srv_sock_v4 = Arc::new(srv_sock_v4);

    let connects_seen = Arc::new(AtomicUsize::new(0));
    let announces_seen = Arc::new(Mutex::new(Vec::new()));
    let drop_connects_remaining = Arc::new(AtomicUsize::new(3));
    let send_spoofed_tx = Arc::new(AtomicBool::new(false));
    let send_action3_err = Arc::new(AtomicBool::new(false));
    let next_conn_id = Arc::new(AtomicUsize::new(1));

    let srv_v4_ref = Arc::clone(&srv_sock_v4);
    let connects_c = Arc::clone(&connects_seen);
    let announces_c = Arc::clone(&announces_seen);
    let drop_c = Arc::clone(&drop_connects_remaining);
    let spoof_c = Arc::clone(&send_spoofed_tx);
    let err3_c = Arc::clone(&send_action3_err);
    let conn_seq = Arc::clone(&next_conn_id);

    let srv_task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((n, src)) = srv_v4_ref.recv_from(&mut buf).await {
            let Some(pkt) = buf.get(..n) else {
                continue;
            };
            if let Ok(tx_id) = decode_udp_connect_request(pkt) {
                connects_c.fetch_add(1, Ordering::AcqRel);
                let rem = drop_c.load(Ordering::Acquire);
                if rem > 0 {
                    drop_c.store(rem.saturating_sub(1), Ordering::Release);
                    continue;
                }
                let cid = 0xAA00_0000_0000_0000_u64.saturating_add(
                    u64::try_from(conn_seq.fetch_add(1, Ordering::AcqRel)).unwrap_or(1),
                );
                let reply = encode_udp_connect_response(tx_id, cid);
                let _ = srv_v4_ref
                    .send_to(&reply, &TargetEndpoint::SocketAddr(src))
                    .await;
                continue;
            }
            if let Ok(ann) = decode_udp_announce_request(pkt) {
                announces_c
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(ann.clone());
                if err3_c.load(Ordering::Acquire) {
                    let err_pkt =
                        encode_udp_error_response(ann.transaction_id, "tracker overloaded");
                    let _ = srv_v4_ref
                        .send_to(&err_pkt, &TargetEndpoint::SocketAddr(src))
                        .await;
                    continue;
                }
                if spoof_c.swap(false, Ordering::AcqRel) {
                    let spoof = encode_udp_announce_response(
                        ann.transaction_id ^ 0xFFFF_FFFF,
                        60,
                        1,
                        1,
                        &[SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
                            6881,
                        )],
                    );
                    let _ = srv_v4_ref
                        .send_to(&spoof, &TargetEndpoint::SocketAddr(src))
                        .await;
                }
                let real_reply = encode_udp_announce_response(
                    ann.transaction_id,
                    900,
                    3,
                    9,
                    &[SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
                        51413,
                    )],
                );
                let _ = srv_v4_ref
                    .send_to(&real_reply, &TargetEndpoint::SocketAddr(src))
                    .await;
            }
        }
    });

    let client_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wan_c",
        tls.clone(),
    ));
    let client = Arc::new(CompartmentTrackerClient::new(
        Arc::clone(&client_tr) as Arc<dyn NetTransport>,
        tls.clone(),
        PrivacyPolicy::default(),
        Arc::new(clock.clone()),
    ));

    // (a) + (f): 3 lost packets -> 15 * 2^n s retransmit schedule (15s, 30s, 60s) + BEP 41 URLData.
    let c_clone = Arc::clone(&client);
    let url = "udp://203.0.113.20:6969/announce?passkey=secret_bep41";
    let handle = tokio::spawn(async move {
        c_clone
            .announce(url, sample_req(TrackerEvent::Started, true))
            .await
    });
    yield_steps(8).await;
    assert_eq!(connects_seen.load(Ordering::Acquire), 1);

    clock.advance_ms(14_999);
    yield_steps(6).await;
    assert_eq!(connects_seen.load(Ordering::Acquire), 1);

    clock.advance_ms(1); // t = 15_000 ms (+15s)
    yield_steps(8).await;
    assert_eq!(connects_seen.load(Ordering::Acquire), 2);

    clock.advance_ms(29_999);
    yield_steps(6).await;
    assert_eq!(connects_seen.load(Ordering::Acquire), 2);

    clock.advance_ms(1); // t = 45_000 ms (+30s)
    yield_steps(8).await;
    assert_eq!(connects_seen.load(Ordering::Acquire), 3);

    clock.advance_ms(59_999);
    yield_steps(6).await;
    assert_eq!(connects_seen.load(Ordering::Acquire), 3);

    clock.advance_ms(1); // t = 105_000 ms (+60s) -> 4th connect succeeds -> announce succeeds!
    yield_steps(10).await;
    let first_res = handle.await;
    assert!(first_res.is_ok());
    if let Ok(Ok(resp)) = first_res {
        assert_eq!(resp.interval_secs, 900);
        assert_eq!(resp.complete, Some(9));
        assert_eq!(resp.incomplete, Some(3));
        assert_eq!(
            resp.peers,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
                51413
            )]
        );
    } else {
        panic!("expected UDP announce to succeed after 3 retries");
    }
    assert_eq!(connects_seen.load(Ordering::Acquire), 4);
    {
        let anns = announces_seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(anns.len(), 1);
        assert_eq!(
            anns.first().map(|a| a.url_data.as_slice()),
            Some(b"/announce?passkey=secret_bep41".as_slice())
        );
    }

    // (b) + (c): Before 60s expiry (t + 59s), connection_id is reused (NO fresh connect)
    // AND mismatched transaction_id is ignored before real reply arrives.
    clock.advance_ms(59_000);
    send_spoofed_tx.store(true, Ordering::Release);
    let second_res = client
        .announce(url, sample_req(TrackerEvent::None, true))
        .await;
    assert!(second_res.is_ok());
    assert_eq!(connects_seen.load(Ordering::Acquire), 4);
    if let Ok(r2) = second_res {
        assert_eq!(
            r2.peers,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
                51413
            )]
        );
    }

    // At >= 60s since connect (t + 1s = 60s elapsed), connection_id expires -> triggers fresh connect!
    clock.advance_ms(1_000);
    let third_res = client
        .announce(url, sample_req(TrackerEvent::None, true))
        .await;
    assert!(third_res.is_ok());
    assert_eq!(connects_seen.load(Ordering::Acquire), 5);

    // (d) action=3 error parsing.
    send_action3_err.store(true, Ordering::Release);
    let err_res = client
        .announce(url, sample_req(TrackerEvent::None, true))
        .await;
    assert_eq!(
        err_res,
        Err(TrackerError::TrackerFailureReason(
            "tracker overloaded".to_owned()
        ))
    );
    send_action3_err.store(false, Ordering::Release);
    srv_task.abort();

    // (e) IPv6 18-byte compact peer parsing over IPv6 UDP tracker.
    let v6_c_tr = harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "wan_c".to_owned(),
            address_family: bt_net::AddressFamilyPolicy::Ipv6Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: false,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wan_c",
        tls.clone(),
    );
    let v6_t_tr = harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "wan_t".to_owned(),
            address_family: bt_net::AddressFamilyPolicy::Ipv6Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: false,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wan_t",
        tls.clone(),
    );
    let Ok(srv_sock_v6) = v6_t_tr.bind_udp(6970).await else {
        panic!("IPv6 UDP tracker bind failed");
    };
    let srv_v6_task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((n, src)) = srv_sock_v6.recv_from(&mut buf).await {
            let Some(pkt) = buf.get(..n) else {
                continue;
            };
            if let Ok(tx_id) = decode_udp_connect_request(pkt) {
                let _ = srv_sock_v6
                    .send_to(
                        &encode_udp_connect_response(tx_id, 0x9988_7766_5544_3322),
                        &TargetEndpoint::SocketAddr(src),
                    )
                    .await;
            } else if let Ok(ann) = decode_udp_announce_request(pkt) {
                let p1 = SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0xABCD, 0, 0, 0, 0, 101)),
                    6881,
                );
                let p2 = SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0xABCD, 0, 0, 0, 0, 102)),
                    6882,
                );
                let reply = encode_udp_announce_response(ann.transaction_id, 600, 1, 2, &[p1, p2]);
                let _ = srv_sock_v6
                    .send_to(&reply, &TargetEndpoint::SocketAddr(src))
                    .await;
            }
        }
    });

    let client_v6 = CompartmentTrackerClient::new(
        Arc::new(v6_c_tr),
        tls.clone(),
        PrivacyPolicy::default(),
        Arc::new(clock.clone()),
    );
    let v6_resp = client_v6
        .announce(
            "udp://[2001:4860:1::20]:6970/announce",
            sample_req(TrackerEvent::Started, false),
        )
        .await;
    if let Err(ref e) = v6_resp {
        panic!("v6_resp failed: {e:?}");
    }
    if let Ok(r) = v6_resp {
        assert_eq!(r.peers.len(), 2);
        assert!(r.peers.iter().all(SocketAddr::is_ipv6));
    }
    srv_v6_task.abort();

    // (g) Truncated <16/<20 byte replies dropped safely without panic.
    let Ok(trunc_srv) = trk_tr.bind_udp(6971).await else {
        panic!("trunc UDP server bind failed");
    };
    let trunc_task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((n, src)) = trunc_srv.recv_from(&mut buf).await {
            let Some(pkt) = buf.get(..n) else {
                continue;
            };
            if let Ok(tx_id) = decode_udp_connect_request(pkt) {
                // Send truncated 15-byte connect reply with matching tx_id.
                let mut bad = encode_udp_connect_response(tx_id, 42).to_vec();
                bad.pop();
                let _ = trunc_srv
                    .send_to(&bad, &TargetEndpoint::SocketAddr(src))
                    .await;
            }
        }
    });
    let trunc_res = client
        .announce(
            "udp://203.0.113.20:6971/announce",
            sample_req(TrackerEvent::Started, false),
        )
        .await;
    assert!(matches!(trunc_res, Err(TrackerError::InvalidResponse(_))));
    trunc_task.abort();

    // ProxyUdpSessionKey isolation: two distinct UDP trackers behind SOCKS5 keep distinct cache entries.
    let proxy_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    harness.add_interface("proxy_net", vec![proxy_ip]);
    let proxy_srv_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "proxy_net",
        tls.clone(),
    );
    let Ok(socks_tcp) = proxy_srv_tr.listen_tcp(1080).await else {
        panic!("socks tcp listen failed");
    };
    let Ok(socks_udp) = proxy_srv_tr.bind_udp(1081).await else {
        panic!("socks udp bind failed");
    };
    let socks_udp = Arc::new(socks_udp);
    let Ok(t_a) = trk_tr.bind_udp(6981).await else {
        panic!("tracker A bind failed");
    };
    let Ok(t_b) = trk_tr.bind_udp(6982).await else {
        panic!("tracker B bind failed");
    };
    let t_a = Arc::new(t_a);
    let t_b = Arc::new(t_b);
    let t_a_addr = SocketAddr::new(trk_v4, 6981);
    let t_b_addr = SocketAddr::new(trk_v4, 6982);

    let proxy_task = tokio::spawn(run_simple_socks5_udp_proxy(
        socks_tcp,
        Arc::clone(&socks_udp),
        BTreeMap::from([
            ("trk-a.example".to_owned(), t_a_addr),
            ("trk-b.example".to_owned(), t_b_addr),
        ]),
    ));
    let t_a_task = tokio::spawn(run_simple_udp_tracker(t_a, 0x1111_2222_3333_4444));
    let t_b_task = tokio::spawn(run_simple_udp_tracker(t_b, 0x5555_6666_7777_8888));

    let proxied_tr = Arc::new(harness.transport(
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "198.51.100.10".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        },
        "wan_c",
        tls.clone(),
    ));
    let proxied_client =
        CompartmentTrackerClient::new(proxied_tr, tls, PrivacyPolicy::default(), Arc::new(clock));
    assert!(
        proxied_client
            .announce(
                "udp://trk-a.example:6981/announce",
                sample_req(TrackerEvent::Started, false),
            )
            .await
            .is_ok()
    );
    yield_steps(4).await;
    assert!(
        proxied_client
            .announce(
                "udp://trk-b.example:6982/announce",
                sample_req(TrackerEvent::Started, false),
            )
            .await
            .is_ok()
    );
    assert_eq!(proxied_client.udp_cache_len(), 2);

    proxy_task.abort();
    t_a_task.abort();
    t_b_task.abort();
}

async fn run_simple_udp_tracker(sock: Arc<Box<dyn TransportDatagram>>, fixed_cid: u64) {
    let mut buf = [0_u8; 4096];
    while let Ok((n, src)) = sock.recv_from(&mut buf).await {
        let Some(pkt) = buf.get(..n) else {
            continue;
        };
        if let Ok(tx_id) = decode_udp_connect_request(pkt) {
            let _ = sock
                .send_to(
                    &encode_udp_connect_response(tx_id, fixed_cid),
                    &TargetEndpoint::SocketAddr(src),
                )
                .await;
        } else if let Ok(ann) = decode_udp_announce_request(pkt) {
            let _ = sock
                .send_to(
                    &encode_udp_announce_response(ann.transaction_id, 60, 1, 2, &[]),
                    &TargetEndpoint::SocketAddr(src),
                )
                .await;
        }
    }
}

async fn run_simple_socks5_udp_proxy(
    mut listener: Box<dyn TransportListener>,
    relay: Arc<Box<dyn TransportDatagram>>,
    host_map: BTreeMap<String, SocketAddr>,
) {
    let Ok(relay_addr) = relay.local_addr() else {
        return;
    };
    let relay_loop_sock = Arc::clone(&relay);
    let _udp_task = tokio::spawn(async move {
        let mut client_map: BTreeMap<SocketAddr, SocketAddr> = BTreeMap::new();
        let mut buf = [0_u8; 4096];
        while let Ok((n, src)) = relay_loop_sock.recv_from(&mut buf).await {
            let Some(pkt) = buf.get(..n) else {
                continue;
            };
            if host_map.values().any(|&v| v == src) {
                if let Some(&cli) = client_map.get(&src)
                    && let Ok(enc) =
                        encode_socks5_udp_datagram(&TargetEndpoint::SocketAddr(src), pkt, true)
                {
                    let _ = relay_loop_sock
                        .send_to(&enc, &TargetEndpoint::SocketAddr(cli))
                        .await;
                }
            } else if let Some(decoded) = decode_socks5_udp_datagram(pkt, src, src) {
                let dst = match decoded.target {
                    TargetEndpoint::SocketAddr(sa) => sa,
                    TargetEndpoint::HostPort { host, .. } => {
                        let Some(&mapped) = host_map.get(&host) else {
                            continue;
                        };
                        mapped
                    }
                };
                client_map.insert(dst, src);
                let _ = relay_loop_sock
                    .send_to(decoded.payload, &TargetEndpoint::SocketAddr(dst))
                    .await;
            }
        }
    });

    let mut held_streams = Vec::new();
    while let Ok((mut stream, _)) = listener.accept().await {
        let mut greet = [0_u8; 3];
        if stream.read(&mut greet).await.is_err() {
            continue;
        }
        let _ = stream.write(&[0x05, 0x00]).await;
        let mut req = [0_u8; 32];
        if stream.read(&mut req).await.is_err() {
            continue;
        }
        let mut reply = vec![0x05, 0x00, 0x00, 0x01];
        if let IpAddr::V4(v4) = relay_addr.ip() {
            reply.extend_from_slice(&v4.octets());
        }
        reply.extend_from_slice(&relay_addr.port().to_be_bytes());
        let _ = stream.write(&reply).await;
        let _ = stream.flush().await;
        held_streams.push(stream);
    }
    let _ = held_streams;
}

/// Timer-spin & stale-endpoint regression suite:
/// (a) 150 unsupported-scheme trackers skipped identically by dispatcher & timer wheel;
/// (b) listen-interface swap leaving stale fallback tier endpoints without spin;
/// (c) pause/resume while HTTP & UDP announces are stalled in flight;
/// (d) hybrid v1/v2 torrent where tier-0 succeeds for v1 and permanently fails v2, falling back to tier-1.
#[tokio::test]
async fn trk_02_timer_spin_stale_endpoint_pause_resume_and_hybrid_split() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7002);
    let tls = empty_tls();

    let client_v4 = IpAddr::V4(Ipv4Addr::new(10, 20, 0, 2));
    let client_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 2, 0, 0, 0, 0, 2));
    let client_v6_new = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 2, 0, 0, 0, 0, 99));
    let trk_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30));
    let trk_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 2, 0, 0, 0, 0, 0x30));
    let trk_fallback = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 31));

    harness.add_interface("cli", vec![client_v4, client_v6]);
    harness.add_interface("cli_v6_new", vec![client_v6_new]);
    harness.add_interface("trk", vec![trk_v4]);
    harness.add_interface("trk_v6", vec![trk_v6]);
    harness.add_interface("trk_fb", vec![trk_fallback]);

    let trk_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk",
        tls.clone(),
    );
    let trk_v6_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk_v6",
        tls.clone(),
    );
    let fb_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk_fb",
        tls.clone(),
    );

    let Ok(http_v4_listener) = trk_tr.listen_tcp(8080).await else {
        panic!("v4 tracker listen failed");
    };
    let Ok(http_v6_listener) = trk_v6_tr.listen_tcp(8081).await else {
        panic!("v6 tracker listen failed");
    };
    let Ok(fb_listener) = fb_tr.listen_tcp(8082).await else {
        panic!("fallback tracker listen failed");
    };

    let v4_reqs = Arc::new(AtomicUsize::new(0));
    let v6_reqs = Arc::new(AtomicUsize::new(0));
    let fb_reqs = Arc::new(AtomicUsize::new(0));
    let stall_v4 = Arc::new(AtomicBool::new(false));
    let v1_hash = InfoHashV1([0x11_u8; 20]);
    let v2_hash = InfoHashV2([0x22_u8; 32]);
    let v2_trunc_hex = percent_hex(&v2_hash.truncated_v1().0);

    let v4_reqs_c = Arc::clone(&v4_reqs);
    let stall_v4_c = Arc::clone(&stall_v4);
    let v2_hex_c = v2_trunc_hex.clone();
    let t_v4 = tokio::spawn(run_scripted_http_server(
        http_v4_listener,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(move |req| {
            v4_reqs_c.fetch_add(1, Ordering::AcqRel);
            if stall_v4_c.load(Ordering::Acquire) {
                return HttpScriptReply::StallForever;
            }
            if req.path_and_query.to_ascii_uppercase().contains(&v2_hex_c) {
                return HttpScriptReply::Respond(http_status_empty(410, "Gone"));
            }
            HttpScriptReply::Respond(http_ok_bencode(&bencode_announce_ok(1800, &[], None)))
        }),
    ));

    let v6_reqs_c = Arc::clone(&v6_reqs);
    let t_v6 = tokio::spawn(run_scripted_http_server(
        http_v6_listener,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(move |_| {
            v6_reqs_c.fetch_add(1, Ordering::AcqRel);
            HttpScriptReply::Respond(http_ok_bencode(&bencode_announce_ok(1800, &[], None)))
        }),
    ));

    let fb_reqs_c = Arc::clone(&fb_reqs);
    let t_fb = tokio::spawn(run_scripted_http_server(
        fb_listener,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(move |_| {
            fb_reqs_c.fetch_add(1, Ordering::AcqRel);
            HttpScriptReply::Respond(http_ok_bencode(&bencode_announce_ok(60, &[], None)))
        }),
    ));

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let client = CompartmentTrackerClient::new(
        Arc::clone(&cli_tr) as Arc<dyn NetTransport>,
        tls.clone(),
        PrivacyPolicy::default(),
        Arc::new(clock.clone()),
    );
    let policy = cli_tr.policy().clone();

    // (a) 150 unsupported-scheme trackers + 1 valid HTTP tracker -> zero timer spin!
    let mut rng = SimRng::from_seed(8080);
    let mut bad_tiers: Vec<Vec<String>> = (0..150)
        .map(|i| vec![format!("foo://unsupported-{i}.example/announce")])
        .collect();
    for bad in &bad_tiers {
        if let Some(url) = bad.first() {
            assert!(client.should_skip(url, false, &policy));
        }
    }
    let only_bad_swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(v1_hash),
            peer_id: PeerId([0x33_u8; 20]),
            is_private: false,
            left: 1000,
            raw_tiers: bad_tiers.clone(),
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(client_v4, 51413))],
        },
        &mut rng,
        clock.now_ms(),
    );
    assert_eq!(
        only_bad_swarm.next_announce_at_ms(&policy, &client, Some(&client)),
        None
    );

    bad_tiers.push(vec!["http://203.0.113.30:8080/announce".to_owned()]);
    let mut swarm_a = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(v1_hash),
            peer_id: PeerId([0x33_u8; 20]),
            is_private: false,
            left: 1000,
            raw_tiers: bad_tiers,
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(client_v4, 51413))],
        },
        &mut rng,
        clock.now_ms(),
    );
    let due_a = swarm_a.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(due_a.len(), 1);
    for job in due_a {
        assert!(
            swarm_a
                .execute_job(&client, &job, clock.now_ms())
                .await
                .is_ok()
        );
    }
    assert_eq!(v4_reqs.load(Ordering::Acquire), 1);
    for _ in 0..10 {
        assert_eq!(
            swarm_a.next_announce_at_ms(&policy, &client, Some(&client)),
            Some(1_800_000)
        );
        assert!(
            swarm_a
                .collect_due_announces(clock.now_ms(), &policy, &client, Some(&client))
                .is_empty()
        );
    }

    // (b) Listen-interface swap leaving stale fallback tier endpoints without spin or firing.
    let mut swarm_b = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(v1_hash),
            peer_id: PeerId([0x33_u8; 20]),
            is_private: false,
            left: 1000,
            raw_tiers: vec![
                vec!["http://[2001:4860:2::30]:8081/announce".to_owned()],
                vec!["http://203.0.113.31:8082/announce".to_owned()],
            ],
            listen_endpoints: vec![
                ListenEndpoint::local(1, SocketAddr::new(client_v4, 51413)),
                ListenEndpoint::local(2, SocketAddr::new(client_v6, 51413)),
            ],
        },
        &mut rng,
        clock.now_ms(),
    );
    let due_b = swarm_b.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(due_b.len(), 2);
    for job in due_b {
        assert!(
            swarm_b
                .execute_job(&client, &job, clock.now_ms())
                .await
                .is_ok()
        );
    }
    let fb_before_swap = fb_reqs.load(Ordering::Acquire);
    assert_eq!(fb_before_swap, 1);

    // Swap listen endpoints to only a new IPv6 endpoint (evicting ep_v4 fallback slot).
    swarm_b.update_listen_endpoints(
        vec![ListenEndpoint::local(
            3,
            SocketAddr::new(client_v6_new, 51413),
        )],
        clock.now_ms(),
    );
    clock.advance_ms(60_000);
    let due_b2 = swarm_b.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    for job in due_b2 {
        assert_eq!(job.endpoint.id, 3);
        assert!(
            swarm_b
                .execute_job(&client, &job, clock.now_ms())
                .await
                .is_ok()
        );
    }
    clock.advance_ms(1_800_000);
    let due_b3 = swarm_b.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    // Only ep 3 (Tier 0 v6) fires; stale ep 1 fallback Tier 1 NEVER fires again!
    assert_eq!(due_b3.len(), 1);
    assert_eq!(due_b3.first().map(|j| j.key.tier_idx), Some(0));
    assert_eq!(fb_reqs.load(Ordering::Acquire), fb_before_swap);

    // (c) Pause/resume while HTTP & UDP announces are stalled in flight.
    let Ok(stalled_udp) = trk_tr.bind_udp(6975).await else {
        panic!("stalled udp bind failed");
    };
    let stalled_udp_task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while stalled_udp.recv_from(&mut buf).await.is_ok() {
            // Intentionally drop all packets to simulate stalled UDP tracker.
        }
    });
    stall_v4.store(true, Ordering::Release);
    let mut swarm_c = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(v1_hash),
            peer_id: PeerId([0x44_u8; 20]),
            is_private: false,
            left: 1000,
            raw_tiers: vec![vec![
                "http://203.0.113.30:8080/announce".to_owned(),
                "udp://203.0.113.20:6975/announce".to_owned(),
            ]],
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(client_v4, 51413))],
        },
        &mut rng,
        clock.now_ms(),
    );
    swarm_c.set_announce_policy(false, true);
    let due_c = swarm_c.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(due_c.len(), 2);

    let client_arc = Arc::new(client);
    let c_http = Arc::clone(&client_arc);
    let j0 = due_c
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("missing j0"));
    let h_http = tokio::spawn(async move {
        c_http
            .announce_with_context(&j0.url, j0.req, Default::default())
            .await
    });
    let c_udp = Arc::clone(&client_arc);
    let j1 = due_c
        .get(1)
        .cloned()
        .unwrap_or_else(|| panic!("missing j1"));
    let h_udp = tokio::spawn(async move {
        c_udp
            .announce_with_context(&j1.url, j1.req, Default::default())
            .await
    });
    yield_steps(8).await;

    // Pause mid-flight: cancels both tasks, clears `updating`, and emits ZERO `stopped` because `started` never succeeded!
    let stops = swarm_c.pause(&client_arc);
    assert!(stops.is_empty());
    for slot in swarm_c.all_slots().values() {
        assert!(!slot.updating);
    }
    assert!(matches!(h_http.await, Ok(Err(TrackerError::Transport(_)))));
    assert!(matches!(h_udp.await, Ok(Err(TrackerError::Transport(_)))));

    // Unblock HTTP and resume: re-announces cleanly and succeeds!
    stall_v4.store(false, Ordering::Release);
    swarm_c.resume(&client_arc, clock.now_ms());
    let resumed_due = swarm_c.collect_due_announces(
        clock.now_ms(),
        &policy,
        client_arc.as_ref(),
        Some(client_arc.as_ref()),
    );
    assert!(!resumed_due.is_empty());
    let http_job = resumed_due
        .into_iter()
        .find(|j| j.url.starts_with("http://"))
        .unwrap_or_else(|| panic!("expected HTTP job after resume"));
    assert!(
        swarm_c
            .execute_job(&client_arc, &http_job, clock.now_ms())
            .await
            .is_ok()
    );

    // (d) Hybrid v1/v2 split tier: tier-0 succeeds v1 (1800s) and permanently 410s v2 -> tier-1 drives v2 (60s).
    let mut swarm_d = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::Hybrid {
                v1: v1_hash,
                v2: v2_hash,
            },
            peer_id: PeerId([0x55_u8; 20]),
            is_private: false,
            left: 5000,
            raw_tiers: vec![
                vec!["http://203.0.113.30:8080/announce".to_owned()],
                vec!["http://203.0.113.31:8082/announce".to_owned()],
            ],
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(client_v4, 51413))],
        },
        &mut rng,
        clock.now_ms(),
    );
    swarm_d.set_fail_limit(1);
    swarm_d.set_announce_policy(false, false);

    let due_d1 = swarm_d.collect_due_announces(
        clock.now_ms(),
        &policy,
        client_arc.as_ref(),
        Some(client_arc.as_ref()),
    );
    assert_eq!(due_d1.len(), 2);
    for job in due_d1 {
        let _ = swarm_d.execute_job(&client_arc, &job, clock.now_ms()).await;
    }

    // Tier 0 v2 permanently failed with HTTP 410 -> Tier 1 v2 activates immediately!
    let due_d2 = swarm_d.collect_due_announces(
        clock.now_ms(),
        &policy,
        client_arc.as_ref(),
        Some(client_arc.as_ref()),
    );
    assert_eq!(due_d2.len(), 1);
    let d2_job = due_d2.first().unwrap_or_else(|| panic!("missing due_d2"));
    assert_eq!(d2_job.key.tier_idx, 1);
    assert_eq!(d2_job.key.hash_slot, HashSlot::V2Truncated);
    assert!(
        swarm_d
            .execute_job(&client_arc, d2_job, clock.now_ms())
            .await
            .is_ok()
    );

    // Next wakeup must be Tier 1's 60s v2 timer, NOT Tier 0's 1800s v1 timer!
    let t_now = clock.now_ms();
    assert_eq!(
        swarm_d.next_announce_at_ms(&policy, client_arc.as_ref(), Some(client_arc.as_ref())),
        Some(t_now.saturating_add(60_000))
    );
    clock.advance_ms(60_000);
    let due_d3 = swarm_d.collect_due_announces(
        clock.now_ms(),
        &policy,
        client_arc.as_ref(),
        Some(client_arc.as_ref()),
    );
    assert_eq!(due_d3.len(), 1);
    assert_eq!(due_d3.first().map(|j| j.key.tier_idx), Some(1));
    assert_eq!(
        due_d3.first().map(|j| j.key.hash_slot),
        Some(HashSlot::V2Truncated)
    );

    t_v4.abort();
    t_v6.abort();
    t_fb.abort();
    stalled_udp_task.abort();
}

/// SSRF & hostile HTTP tracker defense (loopback, IPv6-mapped, metadata, RFC 1918,
/// pre-baked query args, HTTP 302 redirects to loopback/metadata/IDNA, cross-origin credential
/// stripping, redirect loop cap 5, 1 MiB body size cap, and root `/` default).
#[tokio::test]
async fn trk_03_ssrf_redirects_credentials_idna_and_body_cap() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7003);
    let tls = empty_tls();

    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 2));
    let pub_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));
    let pub2_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 51));
    let lo_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let meta_ip = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("pub", vec![pub_ip]);
    harness.add_interface("pub2", vec![pub2_ip]);
    harness.add_interface("lo", vec![lo_ip]);
    harness.add_interface("meta", vec![meta_ip]);

    // Bind live listeners on loopback & metadata so any SSRF leak would be captured.
    let lo_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lo",
        tls.clone(),
    );
    let _lo_l = lo_tr.listen_tcp(8080).await;
    let meta_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "meta",
        tls.clone(),
    );
    let _meta_l = meta_tr.listen_tcp(80).await;

    let pub_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "pub",
        tls.clone(),
    );
    let pub2_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "pub2",
        tls.clone(),
    );
    let Ok(pub_l) = pub_tr.listen_tcp(8080).await else {
        panic!("pub listen failed");
    };
    let Ok(pub2_l) = pub2_tr.listen_tcp(8080).await else {
        panic!("pub2 listen failed");
    };

    let pub_cap = Arc::new(Mutex::new(Vec::new()));
    let pub2_cap = Arc::new(Mutex::new(Vec::new()));

    let t_pub = tokio::spawn(run_scripted_http_server(
        pub_l,
        Arc::clone(&pub_cap),
        Arc::new(|req| {
            if req.path_and_query.starts_with("/redir-lo") {
                HttpScriptReply::Respond(http_redirect_302("http://127.0.0.1:8080/announce"))
            } else if req.path_and_query.starts_with("/redir-meta") {
                HttpScriptReply::Respond(http_redirect_302(
                    "http://169.254.169.254/latest/meta-data",
                ))
            } else if req.path_and_query.starts_with("/redir-idna") {
                HttpScriptReply::Respond(http_redirect_302("http://xn--evil-9za.example/announce"))
            } else if req.path_and_query.starts_with("/redir-cross") {
                HttpScriptReply::Respond(http_redirect_302("http://203.0.113.51:8080/announce"))
            } else if req.path_and_query.starts_with("/loop") {
                HttpScriptReply::Respond(http_redirect_302("http://203.0.113.50:8080/loop"))
            } else if req.path_and_query.starts_with("/huge") {
                let mut huge = vec![b'a'; 1024 * 1024 + 64];
                if let Some(first) = huge.first_mut() {
                    *first = b'd';
                }
                HttpScriptReply::Respond(http_ok_bencode(&huge))
            } else {
                HttpScriptReply::Respond(http_ok_bencode(&bencode_announce_ok(
                    120,
                    &[SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                        6881,
                    )],
                    Some("tid-ok"),
                )))
            }
        }),
    ));

    let t_pub2 = tokio::spawn(run_scripted_http_server(
        pub2_l,
        Arc::clone(&pub2_cap),
        Arc::new(|_| {
            HttpScriptReply::Respond(http_ok_bencode(&bencode_announce_ok(300, &[], None)))
        }),
    ));

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let client =
        CompartmentTrackerClient::new(cli_tr, tls, PrivacyPolicy::default(), Arc::new(clock));
    let req = sample_req(TrackerEvent::Started, false);

    // Direct SSRF, query-param injection, and IDNA blocks.
    for url in [
        "http://127.0.0.1:8080/admin",
        "http://[::1]:8080/admin",
        "http://[::ffff:127.0.0.1]:8080/admin",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.1:8080/metrics",
        "http://172.16.0.5:8080/panel",
        "http://192.168.1.1/status",
        "http://203.0.113.50:8080/announce?iNfo_HaSh=1234",
        "http://203.0.113.50:8080/announce?EvEnT=stopped",
    ] {
        assert!(
            matches!(
                client.announce(url, req.clone()).await,
                Err(TrackerError::SsrfBlocked(_))
            ),
            "expected SsrfBlocked for {url}"
        );
    }
    assert!(matches!(
        client
            .announce("http://xn--tracker-.example/announce", req.clone())
            .await,
        Err(TrackerError::IdnaBlocked(_))
    ));

    // 302 redirects to loopback, metadata, punycode, and loop limit.
    assert!(matches!(
        client
            .announce("http://203.0.113.50:8080/redir-lo", req.clone())
            .await,
        Err(TrackerError::SsrfBlocked(_))
    ));
    assert!(matches!(
        client
            .announce("http://203.0.113.50:8080/redir-meta", req.clone())
            .await,
        Err(TrackerError::SsrfBlocked(_))
    ));
    assert!(matches!(
        client
            .announce("http://203.0.113.50:8080/redir-idna", req.clone())
            .await,
        Err(TrackerError::IdnaBlocked(_))
    ));
    assert!(matches!(
        client
            .announce("http://203.0.113.50:8080/loop", req.clone())
            .await,
        Err(TrackerError::InvalidResponse(_))
    ));

    // Zero packets ever hit `lo` or `meta` interfaces!
    assert_eq!(harness.interface_stats("lo").map(|s| s.rx_packets), Some(0));
    assert_eq!(
        harness.interface_stats("meta").map(|s| s.rx_packets),
        Some(0)
    );

    // Cross-origin redirect strips Authorization credentials!
    let cross_res = client
        .announce(
            "http://alice:secretpass@203.0.113.50:8080/redir-cross",
            req.clone(),
        )
        .await;
    assert!(cross_res.is_ok());
    {
        let c1 = pub_cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let first_has_auth = c1.iter().any(|r| {
            r.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        });
        assert!(first_has_auth);
        let c2 = pub2_cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let second_has_auth = c2.iter().any(|r| {
            r.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        });
        assert!(!second_has_auth);
    }

    // 1 MiB body cap enforced cleanly.
    assert!(matches!(
        client
            .announce("http://203.0.113.50:8080/huge", req.clone())
            .await,
        Err(TrackerError::InvalidResponse(_))
    ));

    // Omitted path defaults to `/`, percent-encodes `info_hash`/`peer_id`, returns peers & tracker_id.
    let ok_res = client
        .announce("HTTP://203.0.113.50:8080", req.clone())
        .await;
    assert!(ok_res.is_ok());
    if let Ok(r) = ok_res {
        assert_eq!(r.interval_secs, 120);
        assert_eq!(r.tracker_id.as_deref(), Some("tid-ok"));
        assert_eq!(r.peers.len(), 1);
    }
    {
        let c1 = pub_cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let last = c1.last().unwrap_or_else(|| panic!("missing captured req"));
        assert!(last.path_and_query.starts_with("/?"));
        let query = last.path_and_query.split_once('?').map_or("", |(_, q)| q);
        assert_eq!(
            extract_raw_20byte_param(query, "info_hash"),
            Some(req.info_hash.0)
        );
        assert_eq!(
            extract_raw_20byte_param(query, "peer_id"),
            Some(req.peer_id.0)
        );
    }

    t_pub.abort();
    t_pub2.abort();
}

/// BEP 12 tier isolation, zero request flag bleed (`.i2p` -> clearnet),
/// IPv4/IPv6 failure independence, single-fire `started`/`completed`/`stopped`,
/// initial-seed suppression of `completed`, error/fail-count clearing, and session deltas.
#[tokio::test]
async fn trk_04_bep12_tier_isolation_single_fire_events_and_clean_requests() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7004);
    let tls = empty_tls();

    let cli_v4 = IpAddr::V4(Ipv4Addr::new(10, 40, 0, 2));
    let cli_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 4, 0, 0, 0, 0, 2));
    let t0_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 4, 0, 0, 0, 0, 0x40));
    let t1_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 60));

    harness.add_interface("cli", vec![cli_v4, cli_v6]);
    harness.add_interface("t0", vec![t0_v6]);
    harness.add_interface("t1", vec![t1_v4]);
    harness.add_dns_record("dual.tracker.example", vec![t1_v4, t0_v6]);

    let t0_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "t0",
        tls.clone(),
    );
    let t1_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "t1",
        tls.clone(),
    );
    let Ok(t0_l) = t0_tr.listen_tcp(8080).await else {
        panic!("t0 listen failed");
    };
    let Ok(t1_l) = t1_tr.listen_tcp(8080).await else {
        panic!("t1 listen failed");
    };

    let t0_cap = Arc::new(Mutex::new(Vec::new()));
    let t1_cap = Arc::new(Mutex::new(Vec::new()));
    let fail_t1_next = Arc::new(AtomicBool::new(true));

    let t_t0 = tokio::spawn(run_scripted_http_server(
        t0_l,
        Arc::clone(&t0_cap),
        Arc::new(|_| {
            HttpScriptReply::Respond(http_ok_bencode(&bencode_announce_ok(600, &[], None)))
        }),
    ));

    let fail_t1_c = Arc::clone(&fail_t1_next);
    let t_t1 = tokio::spawn(run_scripted_http_server(
        t1_l,
        Arc::clone(&t1_cap),
        Arc::new(move |_| {
            if fail_t1_c.swap(false, Ordering::AcqRel) {
                return HttpScriptReply::Respond(http_status_empty(503, "Busy"));
            }
            // Return 36 bytes = 6 compact IPv4 peers (must NEVER be misparsed as 1x 32B I2P dest!).
            let peers: Vec<SocketAddr> = (1_u8..=6)
                .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)), 6881))
                .collect();
            HttpScriptReply::Respond(http_ok_bencode(&bencode_announce_ok(1800, &peers, None)))
        }),
    ));

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let client = CompartmentTrackerClient::new(
        Arc::clone(&cli_tr) as Arc<dyn NetTransport>,
        tls,
        PrivacyPolicy::default(),
        Arc::new(clock.clone()),
    );
    let policy = cli_tr.policy().clone();
    let mut rng = SimRng::from_seed(9090);

    // Tier 0 contains `.i2p` (skipped cleanly under Clearnet) + IPv6-only tracker.
    // Tier 1 contains clearnet `203.0.113.60`.
    let mut swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x66_u8; 20])),
            peer_id: PeerId([0x77_u8; 20]),
            is_private: true,
            left: 10_000,
            raw_tiers: vec![
                vec![
                    "http://hidden.i2p/announce".to_owned(),
                    "http://[2001:4860:4::40]:8080/announce".to_owned(),
                ],
                vec!["http://203.0.113.60:8080/announce".to_owned()],
            ],
            listen_endpoints: vec![
                ListenEndpoint::local(1, SocketAddr::new(cli_v4, 51413)),
                ListenEndpoint::local(2, SocketAddr::new(cli_v6, 51413)),
            ],
        },
        &mut rng,
        clock.now_ms(),
    );

    // Initial announce: v6 hits Tier 0 IPv6 tracker (`started`), v4 skips Tier 0 and hits Tier 1 (`started` fails 503).
    let due1 = swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(due1.len(), 2);
    let mut v6_key_opt = None;
    let mut v4_key_opt = None;
    for job in due1 {
        let res = swarm.execute_job(&client, &job, clock.now_ms()).await;
        if job.endpoint.id == 2 {
            assert!(res.is_ok());
            v6_key_opt = Some(job.key);
        } else {
            assert!(res.is_err());
            v4_key_opt = Some(job.key);
        }
    }

    // Verify independent v4/v6 fail counters and `started_succeeded` state.
    let v6_key = v6_key_opt.unwrap_or_else(|| panic!("missing v6 job key"));
    let v4_key = v4_key_opt.unwrap_or_else(|| panic!("missing v4 job key"));
    assert_eq!(v6_key.tier_idx, 0);
    assert_eq!(v4_key.tier_idx, 1);
    assert_eq!(swarm.slot(&v6_key).map(|s| s.fails), Some(0));
    assert_eq!(swarm.slot(&v6_key).map(|s| s.started_succeeded), Some(true));
    assert_eq!(swarm.slot(&v4_key).map(|s| s.fails), Some(1));
    assert_eq!(
        swarm.slot(&v4_key).map(|s| s.started_succeeded),
        Some(false)
    );

    // Pause now: `stopped` emitted ONLY for v6 (where `started` succeeded), OMITTED for v4!
    let stop_before_v4 = swarm.pause(&client);
    assert_eq!(stop_before_v4.len(), 1);
    assert_eq!(stop_before_v4.first().map(|j| j.endpoint.id), Some(2));

    // Resume and record session traffic; v4 retries Tier 1 (`started`) and succeeds (clears `fails == 0` & `last_error == None`!), decoding all 6 IPv4 peers!
    swarm.resume(&client, clock.now_ms());
    swarm.record_session_traffic(1024, 10_000, 5_000);
    let due2 = swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(due2.len(), 2);
    for job in due2 {
        let res = swarm.execute_job(&client, &job, clock.now_ms()).await;
        assert!(res.is_ok());
        if job.endpoint.id == 1
            && let Ok(r) = res
        {
            assert_eq!(r.peers.len(), 6);
        }
    }
    assert_eq!(swarm.slot(&v4_key).map(|s| s.fails), Some(0));
    assert!(
        swarm
            .slot(&v4_key)
            .and_then(|s| s.last_error.as_ref())
            .is_none()
    );

    // Download completes: `event=completed` emitted ONCE per active slot!
    swarm.on_download_completed(clock.now_ms());
    let due3 = swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(due3.len(), 2);
    for job in due3 {
        assert_eq!(job.req.event, TrackerEvent::Completed);
        assert!(
            swarm
                .execute_job(&client, &job, clock.now_ms())
                .await
                .is_ok()
        );
    }
    // Subsequent announce must emit `event=None`, never repeating `completed`!
    clock.advance_ms(1_800_000);
    let due4 = swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    for job in due4 {
        assert_eq!(job.req.event, TrackerEvent::None);
    }

    // Verify scoped HMAC `&key=` is uncorrelated across distinct tracker origins (`t0` vs `t1`)
    // while IPv4 & IPv6 announces to the SAME tracker origin share one `&key=`.
    {
        let t0_list = t0_cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let t1_list = t1_cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key_t0_val = swarm.tracker_key_for_url("http://[2001:4860:4::40]:8080/announce");
        let key_t1_val = swarm.tracker_key_for_url("http://203.0.113.60:8080/announce");
        assert_ne!(key_t0_val, key_t1_val);
        let expected_key_t0 = format!("key={key_t0_val:08X}");
        let expected_key_t1 = format!("key={key_t1_val:08X}");
        assert!(
            t0_list
                .iter()
                .all(|r| r.path_and_query.contains(&expected_key_t0))
        );
        assert!(
            t1_list
                .iter()
                .all(|r| r.path_and_query.contains(&expected_key_t1))
        );
    }

    // Same origin across IPv4 & IPv6 endpoints yields the identical HMAC `key`.
    let mut dual_swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x67_u8; 20])),
            peer_id: PeerId(*b"-DK0400-123456789012"),
            is_private: true,
            left: 4096,
            raw_tiers: vec![vec!["http://dual.tracker.example:8080/announce".to_owned()]],
            listen_endpoints: vec![
                ListenEndpoint::local(1, SocketAddr::new(cli_v4, 51413)),
                ListenEndpoint::local(2, SocketAddr::new(cli_v6, 51413)),
            ],
        },
        &mut rng,
        clock.now_ms(),
    );
    let dual_due =
        dual_swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(dual_due.len(), 2);
    let k_ep1 = dual_due.first().map(|j| j.session_key);
    let k_ep2 = dual_due.get(1).map(|j| j.session_key);
    assert!(k_ep1.is_some());
    assert_eq!(k_ep1, k_ep2);

    // Initial seed (`left == 0`) NEVER emits `event=completed`.
    let mut seed_swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x88_u8; 20])),
            peer_id: PeerId([0x99_u8; 20]),
            is_private: false,
            left: 0,
            raw_tiers: vec![vec!["http://203.0.113.60:8080/announce".to_owned()]],
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(cli_v4, 51413))],
        },
        &mut rng,
        clock.now_ms(),
    );
    seed_swarm.on_download_completed(clock.now_ms());
    let seed_due =
        seed_swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(seed_due.len(), 1);
    let seed_job = seed_due
        .first()
        .unwrap_or_else(|| panic!("missing seed job"));
    assert_eq!(seed_job.req.event, TrackerEvent::Started);
    assert!(
        seed_swarm
            .execute_job(&client, seed_job, clock.now_ms())
            .await
            .is_ok()
    );
    clock.advance_ms(1_800_000);
    let seed_due2 =
        seed_swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(
        seed_due2.first().map(|j| j.req.event),
        Some(TrackerEvent::None)
    );

    t_t0.abort();
    t_t1.abort();
}

/// BEP 27 `private=1` strict enforcement (blocks session-global public trackers,
/// DHT, PEX, and LSD, and preserves private UA vs stealth mode privacy rules).
#[tokio::test]
async fn trk_05_bep27_private_torrent_isolation_and_privacy_audit() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7005);
    let tls = empty_tls();

    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2));
    let trk_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 70));
    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("trk", vec![trk_ip]);

    let trk_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk",
        tls.clone(),
    );
    let Ok(trk_l) = trk_tr.listen_tcp(8080).await else {
        panic!("trk listen failed");
    };
    let captured = Arc::new(Mutex::new(Vec::new()));
    let t_trk = tokio::spawn(run_scripted_http_server(
        trk_l,
        Arc::clone(&captured),
        Arc::new(|_| {
            HttpScriptReply::Respond(http_ok_bencode(&bencode_announce_ok(900, &[], None)))
        }),
    ));

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let policy = cli_tr.policy().clone();

    let stealth_privacy = PrivacyPolicy {
        stealth_mode: true,
        private_user_agent: Some("PrivateTrackerClient/1.0".to_owned()),
        ..PrivacyPolicy::default()
    };
    let client =
        CompartmentTrackerClient::new(cli_tr, tls, stealth_privacy, Arc::new(clock.clone()));

    let mut rng = SimRng::from_seed(5555);
    let mut private_swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0xAA_u8; 20])),
            peer_id: PeerId([0xBB_u8; 20]),
            is_private: true,
            left: 4096,
            raw_tiers: vec![vec!["http://203.0.113.70:8080/announce".to_owned()]],
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(cli_ip, 51413))],
        },
        &mut rng,
        clock.now_ms(),
    );

    // Must block DHT, PEX, LSD, and merging global public trackers with PrivatePolicyViolation.
    assert_eq!(
        private_swarm.assert_dht_allowed(),
        Err(TrackerError::PrivatePolicyViolation)
    );
    assert_eq!(
        private_swarm.assert_pex_allowed(),
        Err(TrackerError::PrivatePolicyViolation)
    );
    assert_eq!(
        private_swarm.assert_lsd_allowed(),
        Err(TrackerError::PrivatePolicyViolation)
    );
    assert_eq!(
        private_swarm.add_global_public_trackers(
            vec!["http://203.0.113.99:8080/announce".to_owned()],
            clock.now_ms()
        ),
        Err(TrackerError::PrivatePolicyViolation)
    );

    // Announcing in stealth mode on private=1 preserves real listen port, local IPv4, and private UA;
    // public torrents on the exact same stealth client still scrub port=1, IPs, and User-Agent.
    let due = private_swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(due.len(), 1);
    let priv_job = due.first().unwrap_or_else(|| panic!("missing private job"));
    assert!(
        private_swarm
            .execute_job(&client, priv_job, clock.now_ms())
            .await
            .is_ok()
    );

    let mut public_swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0xCC_u8; 20])),
            peer_id: PeerId([0xDD_u8; 20]),
            is_private: false,
            left: 4096,
            raw_tiers: vec![vec!["http://203.0.113.70:8080/announce".to_owned()]],
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(cli_ip, 51413))],
        },
        &mut rng,
        clock.now_ms(),
    );
    let pub_due =
        public_swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(pub_due.len(), 1);
    let pub_job = pub_due
        .first()
        .unwrap_or_else(|| panic!("missing public job"));
    assert!(
        public_swarm
            .execute_job(&client, pub_job, clock.now_ms())
            .await
            .is_ok()
    );

    {
        let cap = captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(cap.len(), 2);
        let priv_req = cap.first().unwrap_or_else(|| panic!("missing private req"));
        assert!(priv_req.path_and_query.contains("port=51413"));
        assert!(priv_req.path_and_query.contains("&ipv4=10.50.0.2"));
        assert!(!priv_req.path_and_query.contains("&ipv6="));
        let priv_ua = priv_req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.as_str());
        assert_eq!(priv_ua, Some("PrivateTrackerClient/1.0"));

        let pub_req = cap.get(1).unwrap_or_else(|| panic!("missing public req"));
        assert!(pub_req.path_and_query.contains("port=1"));
        assert!(!pub_req.path_and_query.contains("51413"));
        assert!(!pub_req.path_and_query.contains("&ipv4="));
        assert!(!pub_req.path_and_query.contains("&ipv6="));
        let pub_ua = pub_req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.as_str());
        assert_eq!(pub_ua, None);
    }

    t_trk.abort();
}

fn percent_hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[tokio::test]
async fn daybreak_proxy_ssrf_blocks_local_rfc1918_and_internal_hostnames_with_proxy_hostnames() {
    let tls = empty_tls();
    let harness = SimNetHarness::new(0x5017_AA09);
    harness.add_interface("cli", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 99, 2))]);
    let proxy_tr = Arc::new(harness.transport(
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "198.51.100.10".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        },
        "cli",
        tls.clone(),
    ));
    let client = CompartmentTrackerClient::new(
        proxy_tr,
        tls,
        PrivacyPolicy::default(),
        Arc::new(SimClock::new()),
    );
    let req = sample_req(TrackerEvent::Started, false);

    let blocked = [
        "http://127.0.0.1:8080/announce",
        "http://[::1]:8080/announce",
        "http://[::ffff:127.0.0.1]:8080/announce",
        "http://10.0.0.1:8080/announce",
        "http://172.16.0.10:8080/announce",
        "http://192.168.1.1:8080/announce",
        "http://169.254.169.254/announce",
        "http://[fd00::1]/announce",
        "http://[fe80::1]/announce",
        "http://localhost:8080/announce",
        "http://app.localhost:8080/announce",
        "http://printer.local:8080/announce",
        "http://metadata.google.internal/announce",
        "http://router.home.arpa/announce",
        "http://redis:6379/announce",
    ];
    for url in blocked {
        let res = client.announce(url, req.clone()).await;
        assert!(
            matches!(res, Err(TrackerError::SsrfBlocked(_))),
            "Proxy(proxy_hostnames=true) must reject '{url}' with SsrfBlocked, got {res:?}"
        );
    }
}

#[tokio::test]
async fn sec19_canonicalized_public_only_trackers_blocks_announce_and_scrape() {
    let tls = empty_tls();
    let harness = SimNetHarness::new(0x5019_CC01);
    harness.add_interface("cli", vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40))]);
    let clearnet = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let mut cfg = bt_tracker::TrackerClientConfig::default();
    cfg.public_only_trackers
        .insert("http://Tracker.Example.COM:80/announce".to_owned());
    cfg.public_only_trackers
        .insert("https://Secure.Tracker.ORG:443/announce".to_owned());
    let client = CompartmentTrackerClient::new(
        clearnet,
        tls,
        PrivacyPolicy::default(),
        Arc::new(SimClock::new()),
    )
    .with_config(cfg.clone());

    let policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    assert!(bt_tracker::should_skip_tracker_url(
        "HTTP://tracker.example.com/announce",
        true,
        false,
        false,
        &policy,
        &cfg,
    ));
    assert!(bt_tracker::should_skip_tracker_url(
        "https://secure.tracker.org/announce",
        true,
        false,
        false,
        &policy,
        &cfg,
    ));

    let req = sample_req(TrackerEvent::Started, true);
    let ann_res = client
        .announce("HTTP://tracker.example.com/announce", req)
        .await;
    assert!(matches!(ann_res, Err(TrackerError::PrivatePolicyViolation)));

    let scrape_res = client
        .scrape(
            "https://secure.tracker.org/announce",
            &[InfoHashV1([0x11_u8; 20])],
            true,
        )
        .await;
    assert!(matches!(
        scrape_res,
        Err(TrackerError::PrivatePolicyViolation)
    ));
}

#[tokio::test]
async fn trk_golden_profile_freeze_http_udp_and_stealth_policy() {
    assert_eq!(DISKRETE_PEER_ID_PREFIX, *b"-DK0400-");
    assert_eq!(DISKRETE_USER_AGENT, "Diskrete/0.4.0");
    assert_eq!(DISKRETE_BEP10_CLIENT_VERSION, "Diskrete 0.4.0");
    assert_eq!(DISKRETE_DHT_VERSION, *b"DK04");

    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7013_F2EE);
    let tls = empty_tls();

    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 55, 0, 2));
    let trk_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 90));
    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("trk", vec![trk_ip]);

    let trk_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk",
        tls.clone(),
    );
    let Ok(trk_l) = trk_tr.listen_tcp(8080).await else {
        panic!("trk listen failed");
    };
    let captured = Arc::new(Mutex::new(Vec::new()));
    let t_trk = tokio::spawn(run_scripted_http_server(
        trk_l,
        Arc::clone(&captured),
        Arc::new(|_| {
            HttpScriptReply::Respond(http_ok_bencode(&bencode_announce_ok(900, &[], None)))
        }),
    ));

    let Ok(udp_sock) = trk_tr.bind_udp(6969).await else {
        panic!("udp listen failed");
    };
    let udp_sock = Arc::new(udp_sock);
    let udp_anns = Arc::new(Mutex::new(Vec::new()));
    let udp_sock_c = Arc::clone(&udp_sock);
    let udp_anns_c = Arc::clone(&udp_anns);
    let t_udp = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((n, src)) = udp_sock_c.recv_from(&mut buf).await {
            let Some(pkt) = buf.get(..n) else {
                continue;
            };
            if let Ok(tx_id) = decode_udp_connect_request(pkt) {
                let _ = udp_sock_c
                    .send_to(
                        &encode_udp_connect_response(tx_id, 0xDEAD_BEEF_1234_5678),
                        &TargetEndpoint::SocketAddr(src),
                    )
                    .await;
            } else if let Ok(ann) = decode_udp_announce_request(pkt) {
                udp_anns_c
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(ann.clone());
                let _ = udp_sock_c
                    .send_to(
                        &encode_udp_announce_response(ann.transaction_id, 900, 1, 2, &[]),
                        &TargetEndpoint::SocketAddr(src),
                    )
                    .await;
            }
        }
    });

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let policy = cli_tr.policy().clone();

    let std_privacy = PrivacyPolicy::default();
    let client = CompartmentTrackerClient::new(
        Arc::clone(&cli_tr) as Arc<dyn NetTransport>,
        tls.clone(),
        std_privacy.clone(),
        Arc::new(clock.clone()),
    );

    let mut rng = SimRng::from_seed(0x1133_5577);
    let priv_pid = PeerId(generate_peer_id_for_torrent(&mut rng, &std_privacy, true));
    assert_eq!(priv_pid.0.get(..8), Some(b"-DK0400-".as_slice()));

    // 1. Standard private HTTP announce -> exact query param order & canonical 5 headers.
    let mut swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x5A_u8; 20])),
            peer_id: priv_pid,
            is_private: true,
            left: 65_536,
            raw_tiers: vec![vec![
                "http://203.0.113.90:8080/announce?passkey=pt_secret".to_owned(),
            ]],
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(cli_ip, 51413))],
        },
        &mut rng,
        clock.now_ms(),
    );
    let due = swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(due.len(), 1);
    let job = due
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("missing job"));
    assert!(
        swarm
            .execute_job(&client, &job, clock.now_ms())
            .await
            .is_ok()
    );

    // 2. Same-origin Basic Auth -> Authorization appears strictly as 6th header.
    let auth_req = AnnounceRequest {
        info_hash: InfoHashV1([0x5A_u8; 20]),
        peer_id: priv_pid,
        port: 51413,
        uploaded: 0,
        downloaded: 0,
        left: 65_536,
        event: TrackerEvent::Started,
        compact: true,
        numwant: 50,
        is_private: true,
    };
    assert!(
        client
            .announce(
                "http://user:pass@203.0.113.90:8080/announce",
                auth_req.clone()
            )
            .await
            .is_ok()
    );

    // 3. Public stealth mode -> omits User-Agent completely (4 headers, no curl/8.0.0) & randomizes peer_id.
    let stealth_privacy = PrivacyPolicy {
        stealth_mode: true,
        ..PrivacyPolicy::default()
    };
    let stealth_client = CompartmentTrackerClient::new(
        Arc::clone(&cli_tr) as Arc<dyn NetTransport>,
        tls,
        stealth_privacy.clone(),
        Arc::new(clock),
    );
    let stealth_pub_pid = PeerId(generate_peer_id_for_torrent(
        &mut rng,
        &stealth_privacy,
        false,
    ));
    let stealth_priv_pid = PeerId(generate_peer_id_for_torrent(
        &mut rng,
        &stealth_privacy,
        true,
    ));
    assert_ne!(stealth_pub_pid.0.get(..8), Some(b"-DK0400-".as_slice()));
    assert_eq!(stealth_priv_pid.0.get(..8), Some(b"-DK0400-".as_slice()));

    let mut stealth_pub_req = auth_req.clone();
    stealth_pub_req.is_private = false;
    stealth_pub_req.peer_id = stealth_pub_pid;
    assert!(
        stealth_client
            .announce("http://203.0.113.90:8080/announce", stealth_pub_req)
            .await
            .is_ok()
    );

    let mut stealth_priv_req = auth_req.clone();
    stealth_priv_req.is_private = true;
    stealth_priv_req.peer_id = stealth_priv_pid;
    assert!(
        stealth_client
            .announce(
                "http://203.0.113.90:8080/announce?passkey=pt_secret",
                stealth_priv_req,
            )
            .await
            .is_ok()
    );

    {
        let cap = captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(cap.len(), 4);

        let r0 = cap.first().unwrap_or_else(|| panic!("missing r0"));
        assert!(r0.request_line.starts_with("GET /announce?"));
        assert!(r0.request_line.ends_with(" HTTP/1.1"));
        let qs = r0.path_and_query.split_once('?').map_or("", |(_, q)| q);
        let param_keys: Vec<&str> = qs
            .split('&')
            .filter_map(|kv| kv.split_once('=').map(|(k, _)| k))
            .collect();
        assert_eq!(
            param_keys,
            vec![
                "passkey",
                "info_hash",
                "peer_id",
                "port",
                "uploaded",
                "downloaded",
                "left",
                "compact",
                "numwant",
                "event",
                "key",
                "ipv4",
            ]
        );
        assert_eq!(extract_raw_20byte_param(qs, "peer_id"), Some(priv_pid.0));
        assert_eq!(
            r0.headers,
            vec![
                ("Host".to_owned(), "203.0.113.90:8080".to_owned()),
                ("User-Agent".to_owned(), "Diskrete/0.4.0".to_owned()),
                ("Accept".to_owned(), "*/*".to_owned()),
                ("Accept-Encoding".to_owned(), "identity".to_owned()),
                ("Connection".to_owned(), "keep-alive".to_owned()),
            ]
        );

        let r1 = cap.get(1).unwrap_or_else(|| panic!("missing r1"));
        assert_eq!(
            r1.headers
                .iter()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>(),
            vec![
                "Host",
                "User-Agent",
                "Accept",
                "Accept-Encoding",
                "Connection",
                "Authorization",
            ]
        );
        assert_eq!(
            r1.headers.get(4).map(|(k, v)| (k.as_str(), v.as_str())),
            Some(("Connection", "keep-alive"))
        );

        let r2 = cap.get(2).unwrap_or_else(|| panic!("missing r2"));
        assert_eq!(
            r2.headers,
            vec![
                ("Host".to_owned(), "203.0.113.90:8080".to_owned()),
                ("Accept".to_owned(), "*/*".to_owned()),
                ("Accept-Encoding".to_owned(), "identity".to_owned()),
                ("Connection".to_owned(), "keep-alive".to_owned()),
            ]
        );
        assert!(
            !r2.headers
                .iter()
                .any(|(_, v)| v.contains("curl") || v.contains("Diskrete"))
        );

        let r3 = cap.get(3).unwrap_or_else(|| panic!("missing r3"));
        assert_eq!(
            r3.headers,
            vec![
                ("Host".to_owned(), "203.0.113.90:8080".to_owned()),
                ("User-Agent".to_owned(), "Diskrete/0.4.0".to_owned()),
                ("Accept".to_owned(), "*/*".to_owned()),
                ("Accept-Encoding".to_owned(), "identity".to_owned()),
                ("Connection".to_owned(), "keep-alive".to_owned()),
            ]
        );
        let q3 = r3.path_and_query.split_once('?').map_or("", |(_, q)| q);
        assert_eq!(
            extract_raw_20byte_param(q3, "peer_id"),
            Some(stealth_priv_pid.0)
        );
    }

    // 4. BEP 15 UDP announce carries `-DK0400-` peer_id, scoped HMAC `key`, and BEP 41 URLData.
    let udp_ctx = AnnounceRuntimeContext {
        real_listen_port: 51413,
        key: Some(swarm.tracker_key_for_url("udp://203.0.113.90:6969/announce?passkey=udp_tok")),
        ..Default::default()
    };
    assert!(
        client
            .announce_with_context(
                "udp://203.0.113.90:6969/announce?passkey=udp_tok",
                auth_req,
                udp_ctx,
            )
            .await
            .is_ok()
    );
    {
        let anns = udp_anns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let first = anns.first().unwrap_or_else(|| panic!("missing udp ann"));
        assert_eq!(first.peer_id.0.get(..8), Some(b"-DK0400-".as_slice()));
        assert_eq!(
            first.key,
            swarm.tracker_key_for_url("udp://203.0.113.90:6969/announce?passkey=udp_tok")
        );
        assert_eq!(first.url_data, b"/announce?passkey=udp_tok");
    }

    t_trk.abort();
    t_udp.abort();
}

#[tokio::test]
async fn announce_to_all_tiers_defaults_true_for_public_and_false_for_private() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7099);
    let tls = empty_tls();
    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 60, 0, 2));
    harness.add_interface("cli", vec![cli_ip]);
    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let policy = cli_tr.policy().clone();
    let client = CompartmentTrackerClient::new(
        cli_tr,
        tls,
        PrivacyPolicy::default(),
        Arc::new(clock.clone()),
    );
    let mut rng = SimRng::from_seed(0x9970);
    let tiers = vec![
        vec!["http://203.0.113.10:8080/announce".to_owned()],
        vec!["http://203.0.113.11:8080/announce".to_owned()],
    ];

    let mut public_swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x11_u8; 20])),
            peer_id: PeerId(*b"-DK0400-123456789012"),
            is_private: false,
            left: 4096,
            raw_tiers: tiers.clone(),
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(cli_ip, 51413))],
        },
        &mut rng,
        clock.now_ms(),
    );
    let pub_due =
        public_swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(pub_due.len(), 2);

    let mut private_swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x22_u8; 20])),
            peer_id: PeerId(*b"-DK0400-123456789012"),
            is_private: true,
            left: 4096,
            raw_tiers: tiers,
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(cli_ip, 51413))],
        },
        &mut rng,
        clock.now_ms(),
    );
    let priv_due =
        private_swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(priv_due.len(), 1);
    let first = priv_due
        .first()
        .unwrap_or_else(|| panic!("missing priv job"));
    assert_eq!(first.key.tier_idx, 0);

    // Failing Tier 0 wakes Tier 1 strictly as BEP 12 failover on private=1.
    private_swarm.on_announce_failure(
        first,
        TrackerError::TrackerFailureReason("down".to_owned()),
        clock.now_ms(),
    );
    let failover_due =
        private_swarm.collect_due_announces(clock.now_ms(), &policy, &client, Some(&client));
    assert_eq!(failover_due.len(), 1);
    assert_eq!(failover_due.first().map(|j| j.key.tier_idx), Some(1));
}

#[tokio::test]
async fn public_udp_connection_ids_are_isolated_per_info_hash_and_scrapes_uncached() {
    use bt_tracker::{
        decode_udp_announce_request, decode_udp_connect_request, encode_udp_announce_response,
        encode_udp_connect_response,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x70A5_1234);
    let tls = empty_tls();
    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 61, 0, 2));
    let trk_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 95));
    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("trk", vec![trk_ip]);

    let trk_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk",
        tls.clone(),
    );
    let udp_sock = trk_tr
        .bind_udp(6969)
        .await
        .unwrap_or_else(|e| panic!("udp bind failed: {e}"));

    let next_cid = Arc::new(AtomicU64::new(0x1000));
    let connect_count = Arc::new(AtomicU64::new(0));
    let seen_ann_cids = Arc::new(Mutex::new(Vec::<u64>::new()));
    let seen_scrape_batches = Arc::new(Mutex::new(Vec::<(u64, usize)>::new()));

    let next_cid_c = Arc::clone(&next_cid);
    let connect_count_c = Arc::clone(&connect_count);
    let seen_ann_c = Arc::clone(&seen_ann_cids);
    let seen_scrape_c = Arc::clone(&seen_scrape_batches);
    let srv = tokio::spawn(async move {
        let mut buf = vec![0_u8; 4096];
        while let Ok((n, from)) = udp_sock.recv_from(&mut buf).await {
            let pkt = buf.get(..n).unwrap_or(&[]);
            if let Ok(tx_id) = decode_udp_connect_request(pkt) {
                connect_count_c.fetch_add(1, Ordering::Relaxed);
                let cid = next_cid_c.fetch_add(1, Ordering::Relaxed);
                let reply = encode_udp_connect_response(tx_id, cid);
                let _ = udp_sock
                    .send_to(&reply, &TargetEndpoint::SocketAddr(from))
                    .await;
            } else if let Ok(ann) = decode_udp_announce_request(pkt) {
                seen_ann_c
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(ann.connection_id);
                let reply = encode_udp_announce_response(ann.transaction_id, 900, 1, 1, &[]);
                let _ = udp_sock
                    .send_to(&reply, &TargetEndpoint::SocketAddr(from))
                    .await;
            } else if let (Some(cid_b), Some(act_b), Some(tx_b), Some(rest)) = (
                pkt.get(0..8),
                pkt.get(8..12),
                pkt.get(12..16),
                pkt.get(16..),
            ) && let (Ok(cid_arr), Ok(act_arr), Ok(tx_arr)) = (
                <[u8; 8]>::try_from(cid_b),
                <[u8; 4]>::try_from(act_b),
                <[u8; 4]>::try_from(tx_b),
            ) && u32::from_be_bytes(act_arr) == 2
                && rest.len().rem_euclid(20) == 0
            {
                let cid = u64::from_be_bytes(cid_arr);
                let tx_id = u32::from_be_bytes(tx_arr);
                let hash_count = rest.len() / 20;
                seen_scrape_c
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((cid, hash_count));
                let mut reply =
                    Vec::with_capacity(8_usize.saturating_add(hash_count.saturating_mul(12)));
                reply.extend_from_slice(&2_u32.to_be_bytes());
                reply.extend_from_slice(&tx_id.to_be_bytes());
                for _ in 0..hash_count {
                    reply.extend_from_slice(&5_u32.to_be_bytes());
                    reply.extend_from_slice(&2_u32.to_be_bytes());
                    reply.extend_from_slice(&1_u32.to_be_bytes());
                }
                let _ = udp_sock
                    .send_to(&reply, &TargetEndpoint::SocketAddr(from))
                    .await;
            }
        }
    });

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let client =
        CompartmentTrackerClient::new(cli_tr, tls, PrivacyPolicy::default(), Arc::new(clock));
    let url = "udp://203.0.113.95:6969/announce";
    let ih_a = InfoHashV1([0xAA_u8; 20]);
    let ih_b = InfoHashV1([0xBB_u8; 20]);

    // 1. Public multi-hash scrape issues 1 connect + 1 single-hash scrape per hash and skips cache.
    let scrape_res = client
        .scrape(url, &[ih_a, ih_b], false)
        .await
        .unwrap_or_else(|e| panic!("public scrape failed: {e}"));
    assert_eq!(scrape_res.files.len(), 2);
    assert_eq!(client.udp_cache_len(), 0);
    assert_eq!(connect_count.load(Ordering::Relaxed), 2);
    {
        let batches = seen_scrape_batches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches.first().map(|b| b.1), Some(1));
        assert_eq!(batches.get(1).map(|b| b.1), Some(1));
        assert_ne!(batches.first().map(|b| b.0), batches.get(1).map(|b| b.0));
    }

    // 2. Two public info-hashes announcing get distinct cached connection_ids.
    let mut pub_a = sample_req(TrackerEvent::Started, false);
    pub_a.info_hash = ih_a;
    let mut pub_b = sample_req(TrackerEvent::Started, false);
    pub_b.info_hash = ih_b;
    client
        .announce(url, pub_a.clone())
        .await
        .unwrap_or_else(|e| panic!("pub_a announce failed: {e}"));
    client
        .announce(url, pub_b)
        .await
        .unwrap_or_else(|e| panic!("pub_b announce failed: {e}"));
    assert_eq!(client.udp_cache_len(), 2);
    // Repeat pub_a hits its own cached connection_id without extra connect.
    client
        .announce(url, pub_a)
        .await
        .unwrap_or_else(|e| panic!("pub_a repeat failed: {e}"));
    assert_eq!(connect_count.load(Ordering::Relaxed), 4);
    {
        let cids = seen_ann_cids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(cids.len(), 3);
        assert_ne!(cids.first(), cids.get(1));
        assert_eq!(cids.first(), cids.get(2));
    }

    client.clear_udp_connection_cache();
    assert_eq!(client.udp_cache_len(), 0);

    // 3. Private torrents continue sharing the per-tracker connection_id entry.
    let mut priv_a = sample_req(TrackerEvent::Started, true);
    priv_a.info_hash = InfoHashV1([0xCC_u8; 20]);
    let mut priv_b = sample_req(TrackerEvent::Started, true);
    priv_b.info_hash = InfoHashV1([0xDD_u8; 20]);
    client
        .announce(url, priv_a)
        .await
        .unwrap_or_else(|e| panic!("priv_a announce failed: {e}"));
    client
        .announce(url, priv_b)
        .await
        .unwrap_or_else(|e| panic!("priv_b announce failed: {e}"));
    assert_eq!(client.udp_cache_len(), 1);

    srv.abort();
}

#[tokio::test]
async fn h13_multi_ip_dns_fallback_http_and_udp() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7130_0001);
    let tls = empty_tls();

    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 70, 0, 2));
    let dead_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 101));
    let live_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 102));

    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("dead", vec![dead_ip]);
    harness.add_interface("live", vec![live_ip]);
    harness.add_dns_record("multi.tracker.example", vec![dead_ip, live_ip]);

    let live_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "live",
        tls.clone(),
    );
    let Ok(live_http) = live_tr.listen_tcp(8080).await else {
        panic!("live http listen failed");
    };
    let live_hits = Arc::new(AtomicUsize::new(0));
    let live_hits_c = Arc::clone(&live_hits);
    let t_live_http = tokio::spawn(run_scripted_http_server(
        live_http,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(move |_| {
            live_hits_c.fetch_add(1, Ordering::AcqRel);
            HttpScriptReply::Respond(http_ok_bencode(&bencode_announce_ok(180, &[], None)))
        }),
    ));

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let client = Arc::new(CompartmentTrackerClient::new(
        cli_tr,
        tls.clone(),
        PrivacyPolicy::default(),
        Arc::new(clock.clone()),
    ));

    // 1. First IP refuses TCP (no listener on dead_ip:8080) -> falls back immediately to live_ip.
    let res1 = client
        .announce(
            "http://multi.tracker.example:8080/announce",
            sample_req(TrackerEvent::Started, false),
        )
        .await;
    assert!(
        res1.is_ok(),
        "HTTP multi-IP fallback on refusal must succeed: {res1:?}"
    );
    assert_eq!(live_hits.load(Ordering::Acquire), 1);

    // 2. First IP stalls in `connect_tcp` forever -> per-target sub-timeout expires at half budget
    //    (7_500 ms) and falls back to live_ip within http_timeout_ms!
    struct StallIpTransport {
        inner: Arc<dyn NetTransport>,
        stall_ip: IpAddr,
    }
    impl NetTransport for StallIpTransport {
        fn policy(&self) -> &CompartmentPolicy {
            self.inner.policy()
        }
        fn is_compartment_ready(&self) -> bool {
            self.inner.is_compartment_ready()
        }
        fn connect_tcp(
            &self,
            target: TargetEndpoint,
        ) -> bt_sim::BoxFuture<'_, Result<Box<dyn TransportStream>, bt_net::NetError>> {
            if matches!(target, TargetEndpoint::SocketAddr(sa) if sa.ip() == self.stall_ip) {
                Box::pin(async move { std::future::pending().await })
            } else {
                self.inner.connect_tcp(target)
            }
        }
        fn listen_tcp(
            &self,
            bind_port: u16,
        ) -> bt_sim::BoxFuture<'_, Result<Box<dyn TransportListener>, bt_net::NetError>> {
            self.inner.listen_tcp(bind_port)
        }
        fn bind_udp(
            &self,
            bind_port: u16,
        ) -> bt_sim::BoxFuture<'_, Result<Box<dyn TransportDatagram>, bt_net::NetError>> {
            self.inner.bind_udp(bind_port)
        }
        fn dns(&self) -> &dyn bt_net::DnsResolver {
            self.inner.dns()
        }
        fn subscribe_compartment_epoch(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
            self.inner.subscribe_compartment_epoch()
        }
    }

    let stalling_tr: Arc<dyn NetTransport> = Arc::new(StallIpTransport {
        inner: Arc::clone(client.transport()),
        stall_ip: dead_ip,
    });
    let stalling_client = Arc::new(CompartmentTrackerClient::new(
        stalling_tr,
        tls.clone(),
        PrivacyPolicy::default(),
        Arc::new(clock.clone()),
    ));
    let dead_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "dead",
        tls,
    );

    let c_http = Arc::clone(&stalling_client);
    let stall_fallback = tokio::spawn(async move {
        c_http
            .announce(
                "http://multi.tracker.example:8080/announce",
                sample_req(TrackerEvent::None, false),
            )
            .await
    });
    yield_steps(8).await;
    // Advance past 7_500ms sub-timeout (15_000 / 2 targets).
    clock.advance_ms(7_500);
    yield_steps(10).await;
    let res2 = stall_fallback.await;
    assert!(
        matches!(res2, Ok(Ok(_))),
        "HTTP multi-IP fallback after sub-timeout must succeed: {res2:?}"
    );
    assert_eq!(live_hits.load(Ordering::Acquire), 2);

    // 3. UDP multi-IP fallback: dead_ip drops UDP packets -> falls back to live_ip after 15s connect timeout.
    let Ok(dead_udp) = dead_tr.bind_udp(6969).await else {
        panic!("dead udp bind failed");
    };
    let t_dead_udp = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while dead_udp.recv_from(&mut buf).await.is_ok() {}
    });
    let Ok(live_udp) = live_tr.bind_udp(6969).await else {
        panic!("live udp bind failed");
    };
    let t_live_udp = tokio::spawn(run_simple_udp_tracker(
        Arc::new(live_udp),
        0xCAFE_0000_0000_0001,
    ));

    let c_udp = Arc::clone(&client);
    let udp_fallback = tokio::spawn(async move {
        c_udp
            .announce(
                "udp://multi.tracker.example:6969/announce",
                sample_req(TrackerEvent::Started, true),
            )
            .await
    });
    yield_steps(8).await;
    clock.advance_ms(15_000);
    yield_steps(10).await;
    let res3 = udp_fallback.await;
    assert!(
        matches!(res3, Ok(Ok(_))),
        "UDP multi-IP fallback must succeed: {res3:?}"
    );

    t_live_http.abort();
    t_dead_udp.abort();
    t_live_udp.abort();
}

#[tokio::test]
async fn h13_udp_bep15_same_port_reuse_and_error_or_timeout_eviction_retry() {
    use std::sync::atomic::AtomicU64;

    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7130_0002);
    let tls = empty_tls();

    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 71, 0, 2));
    let trk_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 110));
    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("trk", vec![trk_ip]);

    let trk_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk",
        tls.clone(),
    );
    let Ok(srv_sock) = trk_tr.bind_udp(6969).await else {
        panic!("udp bind failed");
    };
    let srv_sock = Arc::new(srv_sock);

    let next_cid = Arc::new(AtomicU64::new(0x1000));
    let connect_srcs = Arc::new(Mutex::new(Vec::<(SocketAddr, u64)>::new()));
    let announce_srcs = Arc::new(Mutex::new(Vec::<(SocketAddr, u64)>::new()));
    let reject_cid = Arc::new(AtomicU64::new(0));
    let drop_cid = Arc::new(AtomicU64::new(0));

    let srv_c = Arc::clone(&srv_sock);
    let next_cid_c = Arc::clone(&next_cid);
    let conn_srcs_c = Arc::clone(&connect_srcs);
    let ann_srcs_c = Arc::clone(&announce_srcs);
    let reject_cid_c = Arc::clone(&reject_cid);
    let drop_cid_c = Arc::clone(&drop_cid);

    let srv_task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((n, src)) = srv_c.recv_from(&mut buf).await {
            let Some(pkt) = buf.get(..n) else {
                continue;
            };
            if let Ok(tx_id) = decode_udp_connect_request(pkt) {
                let cid = next_cid_c.fetch_add(1, Ordering::AcqRel);
                conn_srcs_c
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((src, cid));
                let _ = srv_c
                    .send_to(
                        &encode_udp_connect_response(tx_id, cid),
                        &TargetEndpoint::SocketAddr(src),
                    )
                    .await;
            } else if let Ok(ann) = decode_udp_announce_request(pkt) {
                ann_srcs_c
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((src, ann.connection_id));
                if drop_cid_c.load(Ordering::Acquire) == ann.connection_id {
                    continue;
                }
                if reject_cid_c.load(Ordering::Acquire) == ann.connection_id {
                    let err_pkt =
                        encode_udp_error_response(ann.transaction_id, "Connection ID missmatch");
                    let _ = srv_c
                        .send_to(&err_pkt, &TargetEndpoint::SocketAddr(src))
                        .await;
                    continue;
                }
                let reply = encode_udp_announce_response(ann.transaction_id, 600, 1, 2, &[]);
                let _ = srv_c
                    .send_to(&reply, &TargetEndpoint::SocketAddr(src))
                    .await;
            }
        }
    });

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let client = Arc::new(CompartmentTrackerClient::new(
        cli_tr,
        tls,
        PrivacyPolicy::default(),
        Arc::new(clock.clone()),
    ));
    let url = "udp://203.0.113.110:6969/announce";

    // 1. Announce #1 connects (cid 0x1000) and announces on the exact same client source port.
    assert!(
        client
            .announce(url, sample_req(TrackerEvent::Started, true))
            .await
            .is_ok()
    );
    // 2. Announce #2 reuses BOTH cached socket (same ephemeral port) and cached connection_id (0x1000).
    assert!(
        client
            .announce(url, sample_req(TrackerEvent::None, true))
            .await
            .is_ok()
    );
    {
        let conns = connect_srcs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let anns = announce_srcs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(conns.len(), 1);
        assert_eq!(anns.len(), 2);
        assert_eq!(conns.first(), anns.first());
        assert_eq!(conns.first(), anns.get(1));
    }

    // 3. Tracker forgets 0x1000 and replies BEP 15 action=3 error -> client evicts cache,
    //    reconnects once (cid 0x1001), retries announce once, and succeeds!
    reject_cid.store(0x1000, Ordering::Release);
    let retry_res = client
        .announce(url, sample_req(TrackerEvent::None, true))
        .await;
    assert!(
        retry_res.is_ok(),
        "action=3 on cached cid must evict & retry once: {retry_res:?}"
    );
    {
        let conns = connect_srcs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let anns = announce_srcs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(conns.len(), 2);
        assert_eq!(anns.len(), 4);
        assert_eq!(anns.get(2).map(|x| x.1), Some(0x1000));
        assert_eq!(anns.get(3).map(|x| x.1), Some(0x1001));
        assert_eq!(conns.get(1), anns.get(3));
    }

    // 4. Cached session timeout -> client evicts 0x1001, reconnects (cid 0x1002), and succeeds!
    drop_cid.store(0x1001, Ordering::Release);
    let c_clone = Arc::clone(&client);
    let timeout_retry = tokio::spawn(async move {
        c_clone
            .announce(url, sample_req(TrackerEvent::None, true))
            .await
    });
    yield_steps(8).await;
    clock.advance_ms(15_000);
    yield_steps(10).await;
    let res4 = timeout_retry.await;
    assert!(
        matches!(res4, Ok(Ok(_))),
        "timeout on cached cid must evict & retry once: {res4:?}"
    );
    {
        let conns = connect_srcs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(conns.len(), 3);
    }

    srv_task.abort();
}

#[tokio::test]
async fn h13_http_keepalive_reuse_stale_eof_fallback_and_ttl_expiry() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7130_0003);
    let tls = empty_tls();

    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 72, 0, 2));
    let trk_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 120));
    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("trk", vec![trk_ip]);

    let trk_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk",
        tls.clone(),
    );
    let Ok(mut listener) = trk_tr.listen_tcp(8080).await else {
        panic!("http listen failed");
    };

    let accept_count = Arc::new(AtomicUsize::new(0));
    let req_count = Arc::new(AtomicUsize::new(0));
    let drop_after_reply = Arc::new(AtomicBool::new(false));
    let seen_conn_headers = Arc::new(Mutex::new(Vec::<Option<String>>::new()));

    let accept_c = Arc::clone(&accept_count);
    let req_c = Arc::clone(&req_count);
    let drop_c = Arc::clone(&drop_after_reply);
    let hdrs_c = Arc::clone(&seen_conn_headers);

    let srv_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            accept_c.fetch_add(1, Ordering::AcqRel);
            let req_c = Arc::clone(&req_c);
            let drop_c = Arc::clone(&drop_c);
            let hdrs_c = Arc::clone(&hdrs_c);
            tokio::spawn(async move {
                loop {
                    let Some(req) = read_http_request(&mut *stream).await else {
                        break;
                    };
                    req_c.fetch_add(1, Ordering::AcqRel);
                    let conn_val = req
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("connection"))
                        .map(|(_, v)| v.clone());
                    hdrs_c
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(conn_val);

                    let body = bencode_announce_ok(120, &[], None);
                    let mut resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(&body);
                    write_all_stream(&mut *stream, &resp).await;
                    if drop_c.swap(false, Ordering::AcqRel) {
                        let _ = stream.shutdown().await;
                        break;
                    }
                }
            });
        }
    });

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let client = CompartmentTrackerClient::new(
        cli_tr,
        tls,
        PrivacyPolicy::default(),
        Arc::new(clock.clone()),
    );
    let url = "http://203.0.113.120:8080/announce";

    // 1. First announce dials TCP connection #1 and pools it.
    assert!(
        client
            .announce(url, sample_req(TrackerEvent::Started, false))
            .await
            .is_ok()
    );
    assert_eq!(accept_count.load(Ordering::Acquire), 1);
    assert_eq!(client.http_pool_idle_count(), 1);

    // 2. Second announce reuses pooled TCP connection #1 (no second accept!).
    assert!(
        client
            .announce(url, sample_req(TrackerEvent::None, false))
            .await
            .is_ok()
    );
    assert_eq!(accept_count.load(Ordering::Acquire), 1);
    assert_eq!(req_count.load(Ordering::Acquire), 2);
    assert_eq!(client.http_pool_idle_count(), 1);

    // 3. Tell server to close pooled connection #1 right after responding to req #3,
    //    leaving a stale EOF connection in client's pool. Req #4 hits EOF and falls back cleanly!
    drop_after_reply.store(true, Ordering::Release);
    assert!(
        client
            .announce(url, sample_req(TrackerEvent::None, false))
            .await
            .is_ok()
    );
    yield_steps(4).await;
    assert_eq!(accept_count.load(Ordering::Acquire), 1);
    assert!(
        client
            .announce(url, sample_req(TrackerEvent::None, false))
            .await
            .is_ok()
    );
    assert_eq!(accept_count.load(Ordering::Acquire), 2);
    assert_eq!(req_count.load(Ordering::Acquire), 4);
    assert_eq!(client.http_pool_idle_count(), 1);

    // 4. Idle TTL expiry (>30s) evicts pooled connection #2 -> next announce dials #3.
    clock.advance_ms(30_001);
    assert_eq!(client.http_pool_idle_count(), 0);
    assert!(
        client
            .announce(url, sample_req(TrackerEvent::None, false))
            .await
            .is_ok()
    );
    assert_eq!(accept_count.load(Ordering::Acquire), 3);
    assert_eq!(client.http_pool_idle_count(), 1);

    // 5. `clear_udp_connection_cache()` also clears pooled HTTP connections.
    client.clear_udp_connection_cache();
    assert_eq!(client.http_pool_idle_count(), 0);

    {
        let hdrs = seen_conn_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(hdrs.iter().all(|h| h.as_deref() == Some("keep-alive")));
    }

    srv_task.abort();
}

#[tokio::test]
async fn h14_immediate_completed_after_inflight_started_and_paused_guard() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7140_0001);
    let tls = empty_tls();

    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 73, 0, 2));
    harness.add_interface("cli", vec![cli_ip]);
    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let policy = cli_tr.policy().clone();
    let client = CompartmentTrackerClient::new(
        cli_tr,
        tls,
        PrivacyPolicy::default(),
        Arc::new(clock.clone()),
    );

    let mut rng = SimRng::from_seed(0x1401);
    let url = "http://203.0.113.130:8080/announce".to_owned();
    let ep = ListenEndpoint::local(1, SocketAddr::new(cli_ip, 51413));
    let mut swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x14_u8; 20])),
            peer_id: PeerId(*b"-DK0400-141414141414"),
            is_private: true,
            left: 16_384,
            raw_tiers: vec![vec![url.clone()]],
            listen_endpoints: vec![ep],
        },
        &mut rng,
        1_000,
    );

    // Dispatch `Started` (in flight).
    let due1 = swarm.collect_due_announces(1_000, &policy, &client, Some(&client));
    assert_eq!(due1.len(), 1);
    let started_job = due1
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("started job"));
    assert_eq!(started_job.req.event, TrackerEvent::Started);

    // Download completes while `Started` is still in flight.
    swarm.on_download_completed(1_200);

    // `Started` succeeds at t=1_500 with 1800s interval -> must schedule `Completed` IMMEDIATELY at t=1_500!
    let ok_resp = bt_tracker::AnnounceResponse {
        interval_secs: 1800,
        min_interval_secs: None,
        warning_message: None,
        tracker_id: None,
        complete: Some(1),
        incomplete: Some(1),
        peers: Vec::new(),
        external_ip: None,
    };
    swarm.on_announce_success(&started_job, &ok_resp, 1_500);
    assert_eq!(
        swarm.slot(&started_job.key).map(|s| s.started_succeeded),
        Some(true)
    );
    assert_eq!(
        swarm.next_announce_at_ms(&policy, &client, Some(&client)),
        Some(1_500)
    );

    let due2 = swarm.collect_due_announces(1_500, &policy, &client, Some(&client));
    assert_eq!(due2.len(), 1);
    let comp_job = due2.first().cloned().unwrap_or_else(|| panic!("comp job"));
    assert_eq!(comp_job.req.event, TrackerEvent::Completed);

    // After `Completed` succeeds, next announce uses normal 1800s interval.
    swarm.on_announce_success(&comp_job, &ok_resp, 1_600);
    assert_eq!(
        swarm.next_announce_at_ms(&policy, &client, Some(&client)),
        Some(1_600_u64.saturating_add(1_800_000))
    );

    // Paused guard: a late `Started` callback arriving while paused must NOT set `started_succeeded = true`.
    let mut paused_swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x15_u8; 20])),
            peer_id: PeerId(*b"-DK0400-151515151515"),
            is_private: true,
            left: 16_384,
            raw_tiers: vec![vec![url]],
            listen_endpoints: vec![ep],
        },
        &mut rng,
        2_000,
    );
    let p_due = paused_swarm.collect_due_announces(2_000, &policy, &client, Some(&client));
    let p_job = p_due.first().cloned().unwrap_or_else(|| panic!("p_job"));
    paused_swarm.set_paused_without_client(true);
    paused_swarm.on_announce_success(&p_job, &ok_resp, 2_100);
    assert_eq!(
        paused_swarm.slot(&p_job.key).map(|s| s.started_succeeded),
        Some(false)
    );
}

#[tokio::test]
async fn h14_preserves_slot_state_across_tier_edits_and_endpoint_updates() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7140_0002);
    let tls = empty_tls();

    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 74, 0, 2));
    let cli_ip2 = IpAddr::V4(Ipv4Addr::new(10, 74, 0, 3));
    harness.add_interface("cli", vec![cli_ip, cli_ip2]);
    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let policy = cli_tr.policy().clone();
    let client =
        CompartmentTrackerClient::new(cli_tr, tls, PrivacyPolicy::default(), Arc::new(clock));

    let mut rng = SimRng::from_seed(0x1402);
    let t1 = "http://203.0.113.140:8080/announce".to_owned();
    let t2 = "http://203.0.113.141:8080/announce".to_owned();
    let ep1 = ListenEndpoint::local(1, SocketAddr::new(cli_ip, 51413));
    let ep2 = ListenEndpoint::local(2, SocketAddr::new(cli_ip2, 51413));

    let mut swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x24_u8; 20])),
            peer_id: PeerId(*b"-DK0400-242424242424"),
            is_private: true,
            left: 8_192,
            raw_tiers: vec![vec![t1.clone()]],
            listen_endpoints: vec![ep1],
        },
        &mut rng,
        1_000,
    );

    let ok_resp = bt_tracker::AnnounceResponse {
        interval_secs: 900,
        min_interval_secs: None,
        warning_message: None,
        tracker_id: Some("tid-preserve".to_owned()),
        complete: Some(3),
        incomplete: Some(0),
        peers: Vec::new(),
        external_ip: None,
    };

    // Complete `Started` + `Completed` on t1.
    let due_start = swarm.collect_due_announces(1_000, &policy, &client, Some(&client));
    let job_start = due_start
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("start"));
    assert_eq!(job_start.req.event, TrackerEvent::Started);
    swarm.on_announce_success(&job_start, &ok_resp, 1_100);

    swarm.on_download_completed(1_200);
    let due_comp = swarm.collect_due_announces(1_200, &policy, &client, Some(&client));
    let job_comp = due_comp.first().cloned().unwrap_or_else(|| panic!("comp"));
    assert_eq!(job_comp.req.event, TrackerEvent::Completed);
    swarm.on_announce_success(&job_comp, &ok_resp, 1_300);

    // Tier edit adding t2 and moving t1 to tier 1 must preserve t1's completed/started state
    // without re-arming `completed_pending`!
    swarm.replace_tiers(vec![vec![t2.clone()], vec![t1.clone()]], 2_000);
    let t1_new_key = bt_tracker::TrackerSlotKey {
        tier_idx: 1,
        tracker_idx: 0,
        hash_slot: HashSlot::V1,
        endpoint_id: ep1.id,
    };
    let t1_slot = swarm
        .slot(&t1_new_key)
        .unwrap_or_else(|| panic!("t1 slot after move"));
    assert!(t1_slot.started_succeeded);
    assert!(t1_slot.completed_sent);
    assert!(!t1_slot.completed_pending);
    assert_eq!(t1_slot.tracker_id.as_deref(), Some("tid-preserve"));
    assert_eq!(t1_slot.next_announce_ms, 1_300_u64.saturating_add(900_000));

    // Endpoint update keeping ep1 and adding ep2 must NOT re-arm `completed_pending` on t1!
    swarm.update_listen_endpoints(vec![ep1, ep2], 2_500);
    let t1_ep1 = swarm
        .slot(&t1_new_key)
        .unwrap_or_else(|| panic!("t1 ep1 after endpoint update"));
    assert!(t1_ep1.started_succeeded);
    assert!(t1_ep1.completed_sent);
    assert!(!t1_ep1.completed_pending);
    let t1_ep2_key = bt_tracker::TrackerSlotKey {
        endpoint_id: ep2.id,
        ..t1_new_key
    };
    let t1_ep2 = swarm
        .slot(&t1_ep2_key)
        .unwrap_or_else(|| panic!("t1 ep2 after endpoint update"));
    assert!(!t1_ep2.completed_pending);

    // Removing and re-adding t1 still must not repeat `completed`!
    swarm.replace_tiers(vec![vec![t2]], 3_000);
    swarm.replace_tiers(vec![vec![t1]], 3_500);
    let t1_readded = swarm
        .slot(&bt_tracker::TrackerSlotKey {
            tier_idx: 0,
            tracker_idx: 0,
            hash_slot: HashSlot::V1,
            endpoint_id: ep1.id,
        })
        .unwrap_or_else(|| panic!("t1 readded"));
    assert!(!t1_readded.completed_pending);
}

#[tokio::test]
async fn h14_stale_job_key_and_slot_gen_rejected() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x7140_0003);
    let tls = empty_tls();

    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 75, 0, 2));
    harness.add_interface("cli", vec![cli_ip]);
    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        tls.clone(),
    ));
    let policy = cli_tr.policy().clone();
    let client =
        CompartmentTrackerClient::new(cli_tr, tls, PrivacyPolicy::default(), Arc::new(clock));

    let mut rng = SimRng::from_seed(0x1403);
    let t1 = "http://203.0.113.150:8080/announce".to_owned();
    let t2 = "http://203.0.113.151:8080/announce".to_owned();
    let ep = ListenEndpoint::local(1, SocketAddr::new(cli_ip, 51413));

    let mut swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x34_u8; 20])),
            peer_id: PeerId(*b"-DK0400-343434343434"),
            is_private: true,
            left: 8_192,
            raw_tiers: vec![vec![t1.clone()]],
            listen_endpoints: vec![ep],
        },
        &mut rng,
        1_000,
    );

    let due1 = swarm.collect_due_announces(1_000, &policy, &client, Some(&client));
    assert_eq!(due1.len(), 1);
    let job_t1 = due1.first().cloned().unwrap_or_else(|| panic!("job_t1"));
    assert_eq!(job_t1.key.tier_idx, 0);
    assert_eq!(job_t1.key.tracker_idx, 0);
    let gen_t1 = job_t1.slot_gen;

    // Replace t1 with t2 at the exact same positional TrackerSlotKey (0, 0, V1, 1).
    swarm.replace_tiers(vec![vec![t2]], 1_100);
    let t2_slot_before = swarm
        .slot(&job_t1.key)
        .cloned()
        .unwrap_or_else(|| panic!("t2 slot"));
    assert_ne!(t2_slot_before.slot_gen, gen_t1);

    // Late failure AND late success for `job_t1` must be completely ignored for `t2`.
    swarm.on_announce_failure(
        &job_t1,
        TrackerError::TrackerFailureReason("HTTP 410 Gone".to_owned()),
        1_200,
    );
    let ok_resp = bt_tracker::AnnounceResponse {
        interval_secs: 600,
        min_interval_secs: None,
        warning_message: Some("stale".to_owned()),
        tracker_id: Some("stale-tid".to_owned()),
        complete: Some(1),
        incomplete: Some(0),
        peers: Vec::new(),
        external_ip: None,
    };
    swarm.on_announce_success(&job_t1, &ok_resp, 1_300);
    assert_eq!(swarm.slot(&job_t1.key), Some(&t2_slot_before));

    // Even if `t1` is later re-added at the same positional index (same key AND same URL),
    // `slot_gen` differs so `job_t1` is STILL rejected!
    swarm.replace_tiers(vec![vec![t1]], 1_400);
    let t1_readded_before = swarm
        .slot(&job_t1.key)
        .cloned()
        .unwrap_or_else(|| panic!("t1 readded slot"));
    assert!(t1_readded_before.slot_gen > t2_slot_before.slot_gen);

    swarm.on_announce_failure(
        &job_t1,
        TrackerError::TrackerFailureReason("HTTP 410 Gone".to_owned()),
        1_500,
    );
    swarm.on_announce_success(&job_t1, &ok_resp, 1_600);
    assert_eq!(swarm.slot(&job_t1.key), Some(&t1_readded_before));
}
