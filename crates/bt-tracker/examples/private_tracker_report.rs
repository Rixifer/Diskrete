//! Reproducible Private-Tracker Conformance Evidence Runner.
//!
//! Exercises live mock HTTPS (TLS via `RustlsServerStream` + `StrictTlsConfig`),
//! HTTP, and BEP 15 / BEP 41 UDP trackers inside `SimNetHarness` with `SimClock`,
//! printing verifiable wire transcripts and state-machine assertions for private-tracker
//! staff review (`docs/PRIVATE_TRACKER_CONFORMANCE_REPORT.md`).
//!
//! Run with:
//! `cargo run -p bt-tracker --example private_tracker_report`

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
    RustlsServerStream, SimNetHarness, StrictTlsConfig, TargetEndpoint, TransportListener,
    TransportStream, build_tls_server_config, generate_peer_id_for_torrent,
};
use bt_sim::{Clock, SimClock, SimRng};
use bt_tracker::{
    AnnounceRequest, AnnounceRuntimeContext, CompartmentTrackerClient, HashSlot, ListenEndpoint,
    TrackerBackend, TrackerError, TrackerEvent, TrackerSlotKey, TrackerSwarmConfig,
    TrackerSwarmState, decode_udp_announce_request, decode_udp_connect_request,
    encode_udp_announce_response, encode_udp_connect_response, extract_raw_20byte_param,
};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

#[derive(Clone, Debug)]
struct CapturedHttpReq {
    method: String,
    path_and_query: String,
    headers: Vec<(String, String)>,
}

type Handler = Arc<dyn Fn(&CapturedHttpReq) -> Vec<u8> + Send + Sync>;

fn spawn_mock_https_server(
    hosts: &[&str],
    mut listener: Box<dyn TransportListener>,
    captured: Arc<Mutex<Vec<CapturedHttpReq>>>,
    handler: Handler,
) -> (StrictTlsConfig, tokio::task::JoinHandle<()>) {
    let sans: Vec<String> = hosts.iter().map(|s| (*s).to_owned()).collect();
    let mut params = match CertificateParams::new(sans) {
        Ok(p) => p,
        Err(e) => panic!("CertificateParams failed: {e}"),
    };
    params
        .distinguished_name
        .push(DnType::CommonName, "private.tracker.example");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let key_pair = match KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256) {
        Ok(kp) => kp,
        Err(e) => panic!("KeyPair generation failed: {e}"),
    };
    let cert = match params.self_signed(&key_pair) {
        Ok(c) => c,
        Err(e) => panic!("self_signed cert failed: {e}"),
    };
    let cert_der = CertificateDer::from(cert.der().as_ref().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let client_tls = match StrictTlsConfig::with_custom_roots([cert_der.clone()]) {
        Ok(t) => t,
        Err(e) => panic!("StrictTlsConfig failed: {e}"),
    };
    let server_cfg = match build_tls_server_config(vec![cert_der], key_der) {
        Ok(s) => s,
        Err(e) => panic!("build_tls_server_config failed: {e}"),
    };

    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = Arc::clone(&server_cfg);
            let cap = Arc::clone(&captured);
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(mut tls) = RustlsServerStream::accept(stream, cfg).await else {
                    return;
                };
                let mut raw = Vec::new();
                let mut tmp = [0_u8; 2048];
                let req = loop {
                    if let Some(parsed) = read_http_head(&raw) {
                        break parsed;
                    }
                    let Ok(n) = tls.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if let Some(s) = tmp.get(..n) {
                        raw.extend_from_slice(s);
                    }
                };
                cap.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(req.clone());
                let resp = h(&req);
                write_all_raw(&mut tls, &resp).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (client_tls, task)
}

fn read_http_head(raw: &[u8]) -> Option<CapturedHttpReq> {
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(raw.get(..pos)?).ok()?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path_and_query = parts.next()?.to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    Some(CapturedHttpReq {
        method,
        path_and_query,
        headers,
    })
}

async fn write_all_raw(stream: &mut dyn TransportStream, data: &[u8]) {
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

async fn run_mock_http_server(
    mut listener: Box<dyn TransportListener>,
    captured: Arc<Mutex<Vec<CapturedHttpReq>>>,
    handler: Handler,
) {
    while let Ok((mut stream, _)) = listener.accept().await {
        let cap = Arc::clone(&captured);
        let h = Arc::clone(&handler);
        tokio::spawn(async move {
            let mut raw = Vec::new();
            let mut tmp = [0_u8; 2048];
            let req = loop {
                if let Some(parsed) = read_http_head(&raw) {
                    break parsed;
                }
                let Ok(n) = stream.read(&mut tmp).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                if let Some(s) = tmp.get(..n) {
                    raw.extend_from_slice(s);
                }
            };
            cap.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(req.clone());
            let resp = h(&req);
            write_all_raw(&mut *stream, &resp).await;
            let _ = stream.shutdown().await;
        });
    }
}

fn http_ok(body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn http_302(location: &str) -> Vec<u8> {
    format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

fn http_status(code: u16, reason: &str) -> Vec<u8> {
    format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

fn bencode_reply(
    interval: i64,
    min_interval: Option<i64>,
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
    d.insert(b"complete".to_vec(), BencodeValue::Int(14));
    d.insert(b"incomplete".to_vec(), BencodeValue::Int(3));
    d.insert(b"interval".to_vec(), BencodeValue::Int(interval));
    if let Some(min_iv) = min_interval {
        d.insert(b"min interval".to_vec(), BencodeValue::Int(min_iv));
    }
    d.insert(b"peers".to_vec(), BencodeValue::Bytes(compact));
    if let Some(tid) = tracker_id {
        d.insert(b"tracker id".to_vec(), BencodeValue::from_utf8(tid));
    }
    bt_bencode::encode_value(&BencodeValue::Dict(d))
}

fn redact_passkey(path_and_query: &str) -> String {
    if let Some(idx) = path_and_query.find("passkey=") {
        let prefix = path_and_query.get(..idx.saturating_add(8)).unwrap_or("");
        let rest = path_and_query.get(idx.saturating_add(8)..).unwrap_or("");
        let tail_start = rest.find('&').unwrap_or(rest.len());
        let tail = rest.get(tail_start..).unwrap_or("");
        format!("{prefix}<REDACTED>{tail}")
    } else {
        path_and_query.to_owned()
    }
}

async fn yield_steps(n: usize) {
    for _ in 0..n {
        tokio::task::yield_now().await;
    }
}

async fn run_identity_and_https_fsm(
    clock: &SimClock,
    cli_tr: &Arc<bt_net::SimNetTransport>,
    trk_main_tr: &bt_net::SimNetTransport,
    cli_v4: IpAddr,
) {
    let https_listener = match trk_main_tr.listen_tcp(8443).await {
        Ok(l) => l,
        Err(e) => panic!("HTTPS listener bind failed: {e}"),
    };
    let https_cap = Arc::new(Mutex::new(Vec::new()));
    let (client_tls, https_task) = spawn_mock_https_server(
        &[
            "private.tracker.example",
            "fallback.tracker.example",
            "203.0.113.80",
        ],
        https_listener,
        Arc::clone(&https_cap),
        Arc::new(|_req| {
            // Deliberately reply with interval=10 and min interval=5 to verify >= 30s floor.
            http_ok(&bencode_reply(
                10,
                Some(5),
                &[SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)),
                    51413,
                )],
                Some("pt-sess-01"),
            ))
        }),
    );

    let std_privacy = PrivacyPolicy::default();
    let stealth_privacy = PrivacyPolicy {
        stealth_mode: true,
        ..std_privacy.clone()
    };

    let mut id_rng = SimRng::from_seed(0xAB01_0001);
    let std_pid = PeerId(generate_peer_id_for_torrent(
        &mut id_rng,
        &std_privacy,
        true,
    ));
    let stealth_priv_pid = PeerId(generate_peer_id_for_torrent(
        &mut id_rng,
        &stealth_privacy,
        true,
    ));
    let stealth_pub_pid = PeerId(generate_peer_id_for_torrent(
        &mut id_rng,
        &stealth_privacy,
        false,
    ));
    assert_eq!(std_pid.0.get(..8), Some(DISKRETE_PEER_ID_PREFIX.as_slice()));
    assert_eq!(
        stealth_priv_pid.0.get(..8),
        Some(DISKRETE_PEER_ID_PREFIX.as_slice())
    );
    assert_ne!(
        stealth_pub_pid.0.get(..8),
        Some(DISKRETE_PEER_ID_PREFIX.as_slice())
    );

    println!(
        "[IDENTITY] peer_id_prefix={} ua={} bep10_v=\"{}\" dht_v={} | stealth_priv_keeps_prefix={} stealth_pub_prefix_randomized={} stealth_pub_ua=<omitted>",
        String::from_utf8_lossy(&DISKRETE_PEER_ID_PREFIX),
        DISKRETE_USER_AGENT,
        DISKRETE_BEP10_CLIENT_VERSION,
        String::from_utf8_lossy(&DISKRETE_DHT_VERSION),
        stealth_priv_pid.0.get(..8) == Some(DISKRETE_PEER_ID_PREFIX.as_slice()),
        stealth_pub_pid.0.get(..8) != Some(DISKRETE_PEER_ID_PREFIX.as_slice()),
    );

    let https_client = CompartmentTrackerClient::new(
        Arc::clone(cli_tr) as Arc<dyn NetTransport>,
        client_tls.clone(),
        std_privacy.clone(),
        Arc::new(clock.clone()),
    );
    let policy = cli_tr.policy().clone();
    let mut fsm_rng = SimRng::from_seed(0x7001_0002);
    let mut priv_swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x5A_u8; 20])),
            peer_id: std_pid,
            is_private: true,
            left: 65_536,
            raw_tiers: vec![vec![
                "https://private.tracker.example:8443/announce?passkey=pt_secret_42".to_owned(),
            ]],
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(cli_v4, 51413))],
        },
        &mut fsm_rng,
        clock.now_ms(),
    );

    assert_eq!(
        priv_swarm.assert_dht_allowed(),
        Err(TrackerError::PrivatePolicyViolation)
    );
    assert_eq!(
        priv_swarm.assert_pex_allowed(),
        Err(TrackerError::PrivatePolicyViolation)
    );
    assert_eq!(
        priv_swarm.assert_lsd_allowed(),
        Err(TrackerError::PrivatePolicyViolation)
    );
    assert_eq!(
        priv_swarm.add_global_public_trackers(
            vec!["http://203.0.113.81:8080/announce".to_owned()],
            clock.now_ms(),
        ),
        Err(TrackerError::PrivatePolicyViolation)
    );

    let key0 = TrackerSlotKey {
        tier_idx: 0,
        tracker_idx: 0,
        hash_slot: HashSlot::V1,
        endpoint_id: 1,
    };

    // (a) Initial started
    let jobs1 = priv_swarm.collect_due_announces(
        clock.now_ms(),
        &policy,
        &https_client,
        Some(&https_client),
    );
    assert_eq!(jobs1.len(), 1);
    let j1 = jobs1.first().unwrap_or_else(|| panic!("missing j1"));
    assert_eq!(j1.req.event, TrackerEvent::Started);
    assert!(
        priv_swarm
            .execute_job(&https_client, j1, clock.now_ms())
            .await
            .is_ok()
    );

    let slot_after_start = priv_swarm
        .slot(&key0)
        .unwrap_or_else(|| panic!("missing slot"));
    assert_eq!(slot_after_start.interval_secs, 30);
    assert_eq!(slot_after_start.min_interval_secs, Some(30));
    assert_eq!(
        priv_swarm.next_announce_at_ms(&policy, &https_client, Some(&https_client)),
        Some(clock.now_ms().saturating_add(30_000))
    );

    // Zero min_interval hammering before 30s
    clock.advance_ms(29_999);
    assert!(
        priv_swarm
            .collect_due_announces(clock.now_ms(), &policy, &https_client, Some(&https_client))
            .is_empty()
    );
    clock.advance_ms(1);

    // (b) Periodic announce with session deltas + trackerid
    priv_swarm.record_session_traffic(16_384, 32_768, 32_768);
    let jobs2 = priv_swarm.collect_due_announces(
        clock.now_ms(),
        &policy,
        &https_client,
        Some(&https_client),
    );
    assert_eq!(jobs2.len(), 1);
    let j2 = jobs2.first().unwrap_or_else(|| panic!("missing j2"));
    assert_eq!(j2.req.event, TrackerEvent::None);
    assert_eq!(j2.req.uploaded, 16_384);
    assert_eq!(j2.req.downloaded, 32_768);
    assert!(
        priv_swarm
            .execute_job(&https_client, j2, clock.now_ms())
            .await
            .is_ok()
    );

    // (c) Completion -> event=completed ONCE
    priv_swarm.record_session_traffic(0, 32_768, 0);
    priv_swarm.on_download_completed(clock.now_ms());
    let jobs3 = priv_swarm.collect_due_announces(
        clock.now_ms(),
        &policy,
        &https_client,
        Some(&https_client),
    );
    assert_eq!(jobs3.len(), 1);
    let j3 = jobs3.first().unwrap_or_else(|| panic!("missing j3"));
    assert_eq!(j3.req.event, TrackerEvent::Completed);
    assert!(
        priv_swarm
            .execute_job(&https_client, j3, clock.now_ms())
            .await
            .is_ok()
    );

    clock.advance_ms(30_000);
    let jobs4 = priv_swarm.collect_due_announces(
        clock.now_ms(),
        &policy,
        &https_client,
        Some(&https_client),
    );
    assert_eq!(jobs4.len(), 1);
    let j4 = jobs4.first().unwrap_or_else(|| panic!("missing j4"));
    assert_eq!(j4.req.event, TrackerEvent::None);
    assert!(
        priv_swarm
            .execute_job(&https_client, j4, clock.now_ms())
            .await
            .is_ok()
    );

    // (d) Shutdown/pause -> event=stopped ONCE with numwant=0
    let stop_jobs = priv_swarm.pause(&https_client);
    assert_eq!(stop_jobs.len(), 1);
    let stop_job = stop_jobs
        .first()
        .unwrap_or_else(|| panic!("missing stop_job"));
    assert_eq!(stop_job.req.event, TrackerEvent::Stopped);
    assert_eq!(stop_job.req.numwant, 0);
    https_client.resume();
    assert!(
        https_client
            .announce_with_context(
                &stop_job.url,
                stop_job.req.clone(),
                AnnounceRuntimeContext {
                    real_listen_port: 51413,
                    tracker_id: stop_job.tracker_id.as_deref(),
                    key: Some(stop_job.session_key),
                    ..Default::default()
                },
            )
            .await
            .is_ok()
    );

    // (e) Stealth mode check on private=1 (retains -DK0303- + Diskrete/0.3.3) vs private=0 (randomized + UA omitted)
    let stealth_client = CompartmentTrackerClient::new(
        Arc::clone(cli_tr) as Arc<dyn NetTransport>,
        client_tls,
        stealth_privacy,
        Arc::new(clock.clone()),
    );
    let stealth_priv_req = AnnounceRequest {
        info_hash: InfoHashV1([0x5B_u8; 20]),
        peer_id: stealth_priv_pid,
        port: 51413,
        uploaded: 0,
        downloaded: 0,
        left: 1024,
        event: TrackerEvent::Started,
        compact: true,
        numwant: 50,
        is_private: true,
    };
    assert!(
        stealth_client
            .announce(
                "https://private.tracker.example:8443/announce?passkey=pt_secret_42",
                stealth_priv_req.clone()
            )
            .await
            .is_ok()
    );
    let stealth_pub_req = AnnounceRequest {
        peer_id: stealth_pub_pid,
        is_private: false,
        ..stealth_priv_req
    };
    assert!(
        stealth_client
            .announce(
                "https://private.tracker.example:8443/announce",
                stealth_pub_req
            )
            .await
            .is_ok()
    );

    {
        let cap = https_cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(cap.len(), 7);
        println!(
            "[TRANSCRIPT TRK-01/04/05 HTTPS] captured={} requests (interval clamped 10s->30s, min_interval 5s->30s, canonical_headers=[Host, User-Agent?, Accept, Accept-Encoding, Connection])",
            cap.len()
        );
        for (idx, req) in cap.iter().enumerate() {
            let hdr_names: Vec<&str> = req.headers.iter().map(|(k, _)| k.as_str()).collect();
            let ua = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map_or("<omitted>", |(_, v)| v.as_str());
            if idx < 5 {
                let q = req.path_and_query.split_once('?').map_or("", |(_, qs)| qs);
                assert_eq!(extract_raw_20byte_param(q, "peer_id"), Some(std_pid.0));
                assert_eq!(
                    hdr_names,
                    vec![
                        "Host",
                        "User-Agent",
                        "Accept",
                        "Accept-Encoding",
                        "Connection"
                    ]
                );
            }
            if idx == 5 {
                let q = req.path_and_query.split_once('?').map_or("", |(_, qs)| qs);
                assert_eq!(
                    extract_raw_20byte_param(q, "peer_id"),
                    Some(stealth_priv_pid.0)
                );
                assert_eq!(ua, "Diskrete/0.3.3");
                assert!(req.path_and_query.contains("port=51413"));
                assert_eq!(
                    hdr_names,
                    vec![
                        "Host",
                        "User-Agent",
                        "Accept",
                        "Accept-Encoding",
                        "Connection"
                    ]
                );
            }
            if idx == 6 {
                assert_eq!(ua, "<omitted>");
                assert!(req.path_and_query.contains("port=1"));
                assert_eq!(
                    hdr_names,
                    vec!["Host", "Accept", "Accept-Encoding", "Connection"]
                );
            }
            println!(
                "  #{}: {} {} (User-Agent: {})",
                idx.saturating_add(1),
                req.method,
                redact_passkey(&req.path_and_query),
                ua
            );
        }
    }

    https_task.abort();
}

async fn run_skip_dual_stack_and_ssrf(
    clock: &SimClock,
    harness: &SimNetHarness,
    cli_tr: &Arc<bt_net::SimNetTransport>,
    trk_main_tr: &bt_net::SimNetTransport,
    trk_alt_tr: &bt_net::SimNetTransport,
    cli_v4: IpAddr,
) {
    let empty_tls = match StrictTlsConfig::with_custom_roots(std::iter::empty()) {
        Ok(t) => t,
        Err(e) => panic!("empty StrictTlsConfig failed: {e}"),
    };
    let http_listener = match trk_main_tr.listen_tcp(8080).await {
        Ok(l) => l,
        Err(e) => panic!("HTTP listener bind failed: {e}"),
    };
    let http_alt_listener = match trk_alt_tr.listen_tcp(8080).await {
        Ok(l) => l,
        Err(e) => panic!("HTTP alt listener bind failed: {e}"),
    };
    let http_cap = Arc::new(Mutex::new(Vec::new()));
    let http_alt_cap = Arc::new(Mutex::new(Vec::new()));
    let fail_once = Arc::new(AtomicBool::new(true));
    let fail_once_c = Arc::clone(&fail_once);

    let http_task = tokio::spawn(run_mock_http_server(
        http_listener,
        Arc::clone(&http_cap),
        Arc::new(|req| {
            if req.path_and_query.starts_with("/redir-lo") {
                http_302("http://127.0.0.1:8080/announce")
            } else if req.path_and_query.starts_with("/redir-meta") {
                http_302("http://169.254.169.254/latest/meta-data")
            } else if req.path_and_query.starts_with("/redir-cross") {
                http_302("http://203.0.113.81:8080/announce")
            } else {
                http_ok(&bencode_reply(600, None, &[], None))
            }
        }),
    ));
    let http_alt_task = tokio::spawn(run_mock_http_server(
        http_alt_listener,
        Arc::clone(&http_alt_cap),
        Arc::new(move |_| {
            if fail_once_c.swap(false, Ordering::AcqRel) {
                return http_status(503, "Service Unavailable");
            }
            http_ok(&bencode_reply(
                900,
                None,
                &[SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91)),
                    6881,
                )],
                None,
            ))
        }),
    ));

    let ab_privacy = PrivacyPolicy::default();
    let mut rng = SimRng::from_seed(0x7002_0003);
    let ab_pid = PeerId(generate_peer_id_for_torrent(&mut rng, &ab_privacy, true));
    let policy = cli_tr.policy().clone();
    let http_client = CompartmentTrackerClient::new(
        Arc::clone(cli_tr) as Arc<dyn NetTransport>,
        empty_tls,
        ab_privacy,
        Arc::new(clock.clone()),
    );

    let mut bad_tiers: Vec<Vec<String>> = (0..150)
        .map(|i| vec![format!("foo://unsupported-{i}.example/announce")])
        .collect();
    bad_tiers.push(vec!["http://203.0.113.81:8080/announce".to_owned()]);

    let mut hybrid_swarm = TrackerSwarmState::new(
        TrackerSwarmConfig {
            info_hashes: InfoHashSet::Hybrid {
                v1: InfoHashV1([0x11_u8; 20]),
                v2: InfoHashV2([0x22_u8; 32]),
            },
            peer_id: ab_pid,
            is_private: true,
            left: 16_384,
            raw_tiers: bad_tiers,
            listen_endpoints: vec![ListenEndpoint::local(1, SocketAddr::new(cli_v4, 51413))],
        },
        &mut rng,
        clock.now_ms(),
    );
    let due1 = hybrid_swarm.collect_due_announces(
        clock.now_ms(),
        &policy,
        &http_client,
        Some(&http_client),
    );
    assert_eq!(due1.len(), 2);
    for job in due1 {
        let _ = hybrid_swarm
            .execute_job(&http_client, &job, clock.now_ms())
            .await;
    }
    clock.advance_ms(5_000);
    let due2 = hybrid_swarm.collect_due_announces(
        clock.now_ms(),
        &policy,
        &http_client,
        Some(&http_client),
    );
    for job in due2 {
        let _ = hybrid_swarm
            .execute_job(&http_client, &job, clock.now_ms())
            .await;
    }
    let v1_slot = TrackerSlotKey {
        tier_idx: 150,
        tracker_idx: 0,
        hash_slot: HashSlot::V1,
        endpoint_id: 1,
    };
    assert_eq!(hybrid_swarm.slot(&v1_slot).map(|s| s.fails), Some(0));
    println!(
        "[TRANSCRIPT TRK-02/03] skipped_150_bad_tiers=true hybrid_recovered_fails=0 session_key={:08X}",
        hybrid_swarm.session_key()
    );

    let sample = AnnounceRequest {
        info_hash: InfoHashV1([0x77_u8; 20]),
        peer_id: ab_pid,
        port: 51413,
        uploaded: 0,
        downloaded: 0,
        left: 1024,
        event: TrackerEvent::Started,
        compact: true,
        numwant: 50,
        is_private: true,
    };
    assert!(matches!(
        http_client
            .announce("http://127.0.0.1:8080/admin", sample.clone())
            .await,
        Err(TrackerError::SsrfBlocked(_))
    ));
    assert!(matches!(
        http_client
            .announce("http://169.254.169.254/latest/meta-data", sample.clone())
            .await,
        Err(TrackerError::SsrfBlocked(_))
    ));
    assert!(matches!(
        http_client
            .announce("http://203.0.113.80:8080/redir-lo", sample.clone())
            .await,
        Err(TrackerError::SsrfBlocked(_))
    ));
    assert!(matches!(
        http_client
            .announce("http://203.0.113.80:8080/redir-meta", sample.clone())
            .await,
        Err(TrackerError::SsrfBlocked(_))
    ));
    assert!(matches!(
        http_client
            .announce("http://xn--evil-9za.example/announce", sample.clone())
            .await,
        Err(TrackerError::IdnaBlocked(_))
    ));
    assert!(
        http_client
            .announce("http://alice:secret@203.0.113.80:8080/redir-cross", sample)
            .await
            .is_ok()
    );
    assert_eq!(harness.interface_stats("lo").map(|s| s.rx_packets), Some(0));
    assert_eq!(
        harness.interface_stats("meta").map(|s| s.rx_packets),
        Some(0)
    );

    {
        let hop1 = http_cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let hop2 = http_alt_cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let h1_auth = hop1.iter().any(|r| {
            r.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        });
        let h2_auth = hop2.iter().any(|r| {
            r.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        });
        assert!(h1_auth && !h2_auth);
        println!(
            "[TRANSCRIPT TRK-04 SSRF/REDIRECT] lo_rx_pkts=0 meta_rx_pkts=0 hop1_auth={} hop2_cross_origin_auth_stripped={}",
            h1_auth, !h2_auth
        );
    }

    http_task.abort();
    http_alt_task.abort();
}

async fn run_udp_bep15_bep41(
    clock: &SimClock,
    cli_tr: &Arc<bt_net::SimNetTransport>,
    trk_main_tr: &bt_net::SimNetTransport,
) {
    let empty_tls = match StrictTlsConfig::with_custom_roots(std::iter::empty()) {
        Ok(t) => t,
        Err(e) => panic!("empty StrictTlsConfig failed: {e}"),
    };
    let udp_sock = match trk_main_tr.bind_udp(6969).await {
        Ok(s) => Arc::new(s),
        Err(e) => panic!("UDP tracker bind failed: {e}"),
    };
    let udp_connects = Arc::new(AtomicUsize::new(0));
    let udp_drops = Arc::new(AtomicUsize::new(2));
    let udp_anns = Arc::new(Mutex::new(Vec::new()));
    let udp_sock_c = Arc::clone(&udp_sock);
    let udp_con_c = Arc::clone(&udp_connects);
    let udp_drop_c = Arc::clone(&udp_drops);
    let udp_ann_c = Arc::clone(&udp_anns);
    let udp_task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((n, src)) = udp_sock_c.recv_from(&mut buf).await {
            let Some(pkt) = buf.get(..n) else {
                continue;
            };
            if let Ok(tx_id) = decode_udp_connect_request(pkt) {
                udp_con_c.fetch_add(1, Ordering::AcqRel);
                let rem = udp_drop_c.load(Ordering::Acquire);
                if rem > 0 {
                    udp_drop_c.store(rem.saturating_sub(1), Ordering::Release);
                    continue;
                }
                let _ = udp_sock_c
                    .send_to(
                        &encode_udp_connect_response(tx_id, 0xCAFE_BABE_1234_5678),
                        &TargetEndpoint::SocketAddr(src),
                    )
                    .await;
            } else if let Ok(ann) = decode_udp_announce_request(pkt) {
                udp_ann_c
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(ann.clone());
                let _ = udp_sock_c
                    .send_to(
                        &encode_udp_announce_response(
                            ann.transaction_id,
                            1800,
                            3,
                            14,
                            &[SocketAddr::new(
                                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                                51413,
                            )],
                        ),
                        &TargetEndpoint::SocketAddr(src),
                    )
                    .await;
            }
        }
    });

    let ab_privacy = PrivacyPolicy::default();
    let mut rng = SimRng::from_seed(0x7005_0004);
    let ab_pid = PeerId(generate_peer_id_for_torrent(&mut rng, &ab_privacy, true));
    let udp_client = Arc::new(CompartmentTrackerClient::new(
        Arc::clone(cli_tr) as Arc<dyn NetTransport>,
        empty_tls,
        ab_privacy,
        Arc::new(clock.clone()),
    ));
    let req = AnnounceRequest {
        info_hash: InfoHashV1([0x88_u8; 20]),
        peer_id: ab_pid,
        port: 51413,
        uploaded: 0,
        downloaded: 0,
        left: 4096,
        event: TrackerEvent::Started,
        compact: true,
        numwant: 50,
        is_private: true,
    };
    let u_c = Arc::clone(&udp_client);
    let u_handle = tokio::spawn(async move {
        u_c.announce(
            "udp://203.0.113.80:6969/announce?passkey=udp_bep41_tok",
            req,
        )
        .await
    });
    yield_steps(8).await;
    assert_eq!(udp_connects.load(Ordering::Acquire), 1);
    clock.advance_ms(15_000);
    yield_steps(8).await;
    assert_eq!(udp_connects.load(Ordering::Acquire), 2);
    clock.advance_ms(30_000);
    yield_steps(10).await;
    let udp_res = u_handle.await;
    assert!(matches!(udp_res, Ok(Ok(_))));
    assert_eq!(udp_connects.load(Ordering::Acquire), 3);

    {
        let anns = udp_anns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let first = anns
            .first()
            .unwrap_or_else(|| panic!("missing udp announce"));
        let urldata = String::from_utf8_lossy(&first.url_data);
        assert_eq!(urldata, "/announce?passkey=udp_bep41_tok");
        println!(
            "[TRANSCRIPT TRK-05 UDP BEP15+BEP41] connect_attempts=3 (0s, +15s, +30s) conn_id=0x{:016X} port={} event={:?} url_data={}",
            first.connection_id,
            first.port,
            first.event,
            redact_passkey(&urldata)
        );
    }

    udp_task.abort();
}

async fn run_all() {
    println!("=== Diskrete Private-Tracker Conformance Evidence ===");
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x5140_2026);
    let empty_tls = match StrictTlsConfig::with_custom_roots(std::iter::empty()) {
        Ok(t) => t,
        Err(e) => panic!("empty StrictTlsConfig failed: {e}"),
    };

    let cli_v4 = IpAddr::V4(Ipv4Addr::new(10, 60, 0, 2));
    let cli_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x60, 0, 0, 0, 0, 2));
    let trk_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 80));
    let trk_v4_b = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 81));
    let trk_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x60, 0, 0, 0, 0, 0x80));
    let lo_v4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let meta_v4 = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

    harness.add_interface("cli", vec![cli_v4, cli_v6]);
    harness.add_interface("trk_main", vec![trk_v4, trk_v6]);
    harness.add_interface("trk_alt", vec![trk_v4_b]);
    harness.add_interface("lo", vec![lo_v4]);
    harness.add_interface("meta", vec![meta_v4]);
    harness.add_dns_record("private.tracker.example", vec![trk_v4]);
    harness.add_dns_record("fallback.tracker.example", vec![trk_v4_b]);

    let trk_main_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk_main",
        empty_tls.clone(),
    );
    let trk_alt_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk_alt",
        empty_tls.clone(),
    );
    let lo_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lo",
        empty_tls.clone(),
    );
    let meta_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "meta",
        empty_tls.clone(),
    );
    let _lo_guard = lo_tr.listen_tcp(8080).await;
    let _meta_guard = meta_tr.listen_tcp(80).await;

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        empty_tls,
    ));

    run_identity_and_https_fsm(&clock, &cli_tr, &trk_main_tr, cli_v4).await;
    run_skip_dual_stack_and_ssrf(&clock, &harness, &cli_tr, &trk_main_tr, &trk_alt_tr, cli_v4)
        .await;
    run_udp_bep15_bep41(&clock, &cli_tr, &trk_main_tr).await;
    println!("=== ALL PRIVATE-TRACKER TRANSCRIPTS VERIFIED (TRK-01..05 PASS) ===");
}

fn main() {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
    {
        Ok(r) => r,
        Err(e) => panic!("tokio runtime build failed: {e}"),
    };
    let handle = rt.spawn(run_all());
    if let Err(e) = rt.block_on(handle) {
        panic!("private_tracker_report task panicked: {e}");
    }
}
