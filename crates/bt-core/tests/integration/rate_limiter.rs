//! Regression suite: bandwidth limits must reach the data plane, and the limiter must be
//! correct on every path that moves download bytes.
//!
//! - the production wiring (`SessionHandle::attach_bandwidth_automation`, the call the daemon
//!   makes at start-up) attaches the automation manager to the session limiter; limits set
//!   through the manager change the effective rates and a schedule boundary switches them on
//!   the once-a-minute task without any API call
//! - TCP peer loop: iterations that only write never consume download tokens
//! - uTP downloads stay within `burst + rate x time`
//! - web-seed fetches draw from the global and per-torrent download buckets
//! - magnet-origin web seeds are refused by default, allowed by policy, and a URL that is not in
//!   the torrent's own web-seed list is always refused

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use super::common::{
    all_have_resume, build_v1_torrent, clearnet_policy, empty_tls, handshaken_inbound_driver, pipe,
    pump_until, spawn_node, write_exact,
};
use bt_core::automation::UnixSecondsSource;
use bt_core::peer_conn::{PeerInboundMsg, PeerStream, PeerTransportKind, PeerTxCmd};
use bt_core::peer_table::PeerKey;
use bt_core::{
    AltSpeedScheduler, AutomationManager, BandwidthLimits, BoundPeerContext, ConnectionLimiter,
    CoreError, OutboundTransportPreference, PeerId, PeerSource, SessionHandle, SessionRateLimiter,
    SwarmIdentity, SwarmInitConfig, TorrentId, TorrentSwarm, WebSeedClient, WebSeedConfig,
    run_bound_peer_loop_with_services,
};
use bt_net::{NetError, NetTransport, PrivacyPolicy, SimNetHarness};
use bt_sim::{Clock, SimClock};
use bt_wire::{IpBlocklist, PeerMessage};

/// Monday 2024-01-01 00:00:00 UTC.
const MONDAY_MIDNIGHT_UTC: u64 = 1_704_067_200;

async fn wait_for(mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..400 {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    cond()
}

/// Advances simulated time minute by minute until the session's global limits equal `want`.
async fn advance_until_limits(clock: &SimClock, session: &SessionHandle, want: (u64, u64)) -> bool {
    for _ in 0..240 {
        if session.rate_limiter().global_limits_bps() == want {
            return true;
        }
        clock.advance_ms(1_000);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    session.rate_limiter().global_limits_bps() == want
}

#[test]
fn week_minute_is_utc_with_day_zero_on_sunday() {
    // The Unix epoch was a Thursday.
    assert_eq!(AltSpeedScheduler::week_minute_at_unix_secs(0), 4 * 1_440);
    assert_eq!(
        AltSpeedScheduler::week_minute_at_unix_secs(MONDAY_MIDNIGHT_UTC),
        1_440
    );
    assert_eq!(
        AltSpeedScheduler::week_minute_at_unix_secs(MONDAY_MIDNIGHT_UTC.saturating_add(59)),
        1_440
    );
    assert_eq!(
        AltSpeedScheduler::week_minute_at_unix_secs(MONDAY_MIDNIGHT_UTC.saturating_add(60)),
        1_441
    );
    // Saturday 23:59 is the last minute of the week; the next minute wraps to Sunday 00:00.
    let saturday_2359 = MONDAY_MIDNIGHT_UTC.saturating_add(5 * 86_400 + 23 * 3_600 + 59 * 60);
    assert_eq!(
        AltSpeedScheduler::week_minute_at_unix_secs(saturday_2359),
        10_079
    );
    assert_eq!(
        AltSpeedScheduler::week_minute_at_unix_secs(saturday_2359.saturating_add(60)),
        0
    );
    // Same convention as the scheduler's `(day, hour, minute)` constructor.
    assert_eq!(AltSpeedScheduler::week_minute(1, 0, 1), Ok(1_441));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_wiring_applies_limits_and_switches_them_at_the_schedule_boundary() {
    let harness = SimNetHarness::new(0x5219_0001);
    let clock = harness.clock();
    let (session, _disk, _backend) = spawn_node(
        &harness,
        &clock,
        ("lim0", IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40)), "/lim"),
        &[],
        OutboundTransportPreference::Tcp,
        0x11,
        |_| {},
    )
    .await;

    let automation = Arc::new(AutomationManager::default());
    assert!(!automation.has_rate_limiter());

    // Monday 00:00:30 UTC.
    let unix = Arc::new(AtomicU64::new(MONDAY_MIDNIGHT_UTC.saturating_add(30)));
    let unix_now: UnixSecondsSource = {
        let unix = Arc::clone(&unix);
        Arc::new(move || unix.load(Ordering::Acquire))
    };
    // The same call the daemon makes at start-up.
    session.attach_bandwidth_automation(Arc::clone(&automation), unix_now);
    assert!(automation.has_rate_limiter());
    assert_eq!(automation.last_week_minute(), 1_440);
    assert_eq!(session.rate_limiter().global_limits_bps(), (0, 0));

    // A global limit set through the automation manager reaches the data-plane limiter.
    let normal = BandwidthLimits {
        download_kib_s: 100,
        upload_kib_s: 50,
    };
    let alt = BandwidthLimits {
        download_kib_s: 10,
        upload_kib_s: 5,
    };
    let mut sched = AltSpeedScheduler::new(true, normal, alt);
    // Alt speeds for exactly one minute: Monday 00:01 UTC.
    sched
        .set_minute(1, 0, 1, true)
        .unwrap_or_else(|e| panic!("set_minute failed: {e}"));
    automation.set_scheduler(sched);
    let normal_bps = (100 * 1_024, 50 * 1_024);
    let alt_bps = (10 * 1_024, 5 * 1_024);
    assert_eq!(session.rate_limiter().global_limits_bps(), normal_bps);

    // ...and changes what a transfer can actually take: an unlimited bucket grants the whole
    // request, a limited one at most its burst.
    let probe = session.rate_limiter().for_torrent(TorrentId(7));
    let granted = probe
        .try_acquire_dl(64 * 1024 * 1024)
        .unwrap_or_else(|w| panic!("fresh bucket must have tokens (wait {w} ms)"));
    assert!(
        granted <= 100 * 1_024,
        "download grant {granted} exceeds the configured limit's burst"
    );
    probe.refund_dl(granted);

    // Crossing into the alt-speed minute switches the limits on the minute task alone.
    unix.store(MONDAY_MIDNIGHT_UTC.saturating_add(90), Ordering::Release);
    assert!(
        advance_until_limits(&clock, &session, alt_bps).await,
        "alt limits were not applied at the schedule boundary: {:?}",
        session.rate_limiter().global_limits_bps()
    );
    assert_eq!(automation.last_week_minute(), 1_441);

    // Leaving it switches them back.
    unix.store(MONDAY_MIDNIGHT_UTC.saturating_add(150), Ordering::Release);
    assert!(
        advance_until_limits(&clock, &session, normal_bps).await,
        "normal limits were not restored after the alt-speed window: {:?}",
        session.rate_limiter().global_limits_bps()
    );
    assert_eq!(automation.last_week_minute(), 1_442);

    // A manual toggle uses the real week-minute the task maintains and applies immediately.
    let (active, limits) = automation.toggle_alt_speed(automation.last_week_minute());
    assert!(active);
    assert_eq!(limits, alt);
    assert_eq!(session.rate_limiter().global_limits_bps(), alt_bps);

    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_write_only_iterations_do_not_consume_download_tokens() {
    let clock = SimClock::new();
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
    let tid = TorrentId(31);
    let peer_key = PeerKey(1);
    let block = 16_384_usize;
    let blocks = 32_u32;

    let limiter = SessionRateLimiter::new(Arc::clone(&clock_dyn));
    // Download capped, upload unlimited.
    limiter.set_global_limits_bps(64 * 1_024, 0);
    let probe = limiter.for_torrent(tid);
    let available = |probe: &bt_core::rate_limit::TorrentRateLimiter| -> usize {
        match probe.try_acquire_dl(64 * 1024 * 1024) {
            Ok(n) => {
                probe.refund_dl(n);
                n
            }
            Err(_) => 0,
        }
    };
    let before = available(&probe);
    assert!(before >= block, "bucket starts with tokens ({before})");

    let (meta, _) = build_v1_torrent(
        "dl-leak.bin",
        16_384,
        &[("dl-leak.bin", 3, block.saturating_mul(32))],
        &[],
    );
    let driver = handshaken_inbound_driver(
        meta.info_hashes.primary_v1_or_truncated(),
        blocks,
        16_384,
        u64::from(blocks).saturating_mul(16_384),
    );
    // The remote never sends anything and accepts our bytes in small writes, so the loop spends
    // its time in write-only iterations.
    let (stream, remote) = pipe(usize::MAX, 4_096);
    let (tx, tx_rx) = tokio::sync::mpsc::channel::<PeerTxCmd>(64);
    let (inbound_tx, mut inbound_rx) = tokio::sync::mpsc::channel::<PeerInboundMsg>(256);
    let permit = ConnectionLimiter::new(8, 8)
        .try_acquire_connection()
        .unwrap_or_else(|| panic!("permit"));
    let peer_task = tokio::spawn(run_bound_peer_loop_with_services(
        BoundPeerContext {
            torrent: tid,
            generation: 1,
            peer_key,
            addr: SocketAddr::from(([198, 51, 100, 77], 51_413)),
            transport_kind: PeerTransportKind::Tcp,
        },
        PeerStream::Tcp(Box::new(stream)),
        driver,
        tx_rx,
        inbound_tx,
        clock_dyn,
        permit,
        None,
        Some(limiter.for_peer(tid, peer_key)),
    ));
    // Keep the shard-facing channel drained like the shard would.
    let drain = tokio::spawn(async move { while inbound_rx.recv().await.is_some() {} });

    for index in 0..blocks {
        tx.send(PeerTxCmd::SendMessage(PeerMessage::Piece {
            index,
            begin: 0,
            data: vec![0xA5; block],
        }))
        .await
        .unwrap_or_else(|e| panic!("peer task went away: {e}"));
    }
    let payload = u64::from(blocks).saturating_mul(16_384);
    let mut flushed = false;
    for _ in 0..4_000 {
        if remote.total_written() >= payload {
            flushed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        flushed,
        "peer loop wrote only {} of {payload} bytes",
        remote.total_written()
    );

    // Stop the loop so no read reservation is outstanding, then compare. Simulated time never
    // advanced, so nothing was refilled: any difference is tokens the loop consumed.
    let _ = tx.send(PeerTxCmd::Close).await;
    let _ = peer_task.await;
    drain.abort();
    let after = available(&probe);
    assert_eq!(
        after, before,
        "uploading {payload} bytes consumed download tokens ({before} -> {after})"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn utp_download_stays_within_burst_plus_rate_times_time() {
    const RATE_BPS: u64 = 32 * 1_024;
    // `clamp(rate / 2, 16 KiB, 32 MiB)`.
    const BURST: u64 = 16 * 1_024;
    const TOTAL: usize = 256 * 1_024;

    async fn run(limit_bps: u64) -> u64 {
        let harness = SimNetHarness::new(0x5219_0700 ^ limit_bps);
        let clock = harness.clock();
        let (meta, files) =
            build_v1_torrent("utp-cap.bin", 16_384, &[("utp-cap.bin", 41, TOTAL)], &[]);
        let data = files.first().map(|f| f.1.clone()).unwrap_or_default();
        let (seeder, _sd, _sb) = spawn_node(
            &harness,
            &clock,
            (
                "useed",
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 50)),
                "/seed",
            ),
            &[("utp-cap.bin", data.as_slice())],
            OutboundTransportPreference::Utp,
            0x71,
            |_| {},
        )
        .await;
        let (leecher, _ld, _lb) = spawn_node(
            &harness,
            &clock,
            (
                "uleech",
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 51)),
                "/leech",
            ),
            &[],
            OutboundTransportPreference::Utp,
            0x72,
            |_| {},
        )
        .await;
        leecher.rate_limiter().set_global_limits_bps(limit_bps, 0);

        let tid = TorrentId(77);
        let resume = all_have_resume(tid, &meta, "/seed");
        seeder
            .add_torrent_with_resume(tid, "/seed", meta.clone(), Some(resume), Vec::new(), None)
            .await
            .unwrap_or_else(|e| panic!("seeder add failed: {e}"));
        let seed_addr = seeder
            .utp_listen_addr()
            .unwrap_or_else(|| panic!("missing uTP listener"));
        let started_ms = clock.now_ms();
        leecher
            .add_torrent(
                tid,
                "/leech",
                meta,
                vec![(seed_addr, PeerSource::MagnetHint)],
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("leecher add failed: {e}"));

        let leecher_ref = &leecher;
        let clock_ref = &clock;
        let done = pump_until(&harness, &clock, 10, 4_000, || async move {
            let Some(snap) = leecher_ref.torrent_status(tid).await else {
                return false;
            };
            if limit_bps > 0 {
                // Verified payload can never be ahead of what the bucket has handed out.
                let elapsed_ms = clock_ref.now_ms().saturating_sub(started_ms);
                let allowed = BURST
                    .saturating_add(limit_bps.saturating_mul(elapsed_ms).saturating_div(1_000));
                let have_bytes = u64::from(snap.num_have).saturating_mul(16_384);
                assert!(
                    have_bytes <= allowed,
                    "{have_bytes} verified bytes after {elapsed_ms} ms exceeds burst + rate x time ({allowed})"
                );
            }
            snap.num_pieces > 0 && snap.num_have == snap.num_pieces
        })
        .await;
        assert!(done, "uTP download did not finish (limit {limit_bps} B/s)");
        let elapsed_ms = clock.now_ms().saturating_sub(started_ms);
        leecher.shutdown().await;
        seeder.shutdown().await;
        elapsed_ms
    }

    let total = u64::try_from(TOTAL).unwrap_or(0);
    // Fastest finish the bucket allows: everything beyond the burst arrives at `rate`.
    let floor_ms = total
        .saturating_sub(BURST)
        .saturating_mul(1_000)
        .saturating_div(RATE_BPS);

    let unlimited_ms = run(0).await;
    assert!(
        unlimited_ms < floor_ms / 2,
        "baseline too slow to prove throttling ({unlimited_ms} ms vs floor {floor_ms} ms)"
    );
    let capped_ms = run(RATE_BPS).await;
    assert!(
        capped_ms >= floor_ms,
        "uTP download finished in {capped_ms} ms; a {RATE_BPS} B/s cap needs at least {floor_ms} ms"
    );
}

/// Serves `data` over plaintext HTTP/1.1 range requests on the simulated network.
async fn spawn_range_server(
    harness: &SimNetHarness,
    data: Arc<Vec<u8>>,
    requests: Arc<AtomicUsize>,
) -> tokio::task::JoinHandle<()> {
    let srv_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 60));
    harness.add_interface("ws-srv", vec![srv_ip]);
    harness.add_dns_record("ws.example.org", vec![srv_ip]);
    let srv_t = harness.transport(clearnet_policy(), "ws-srv", empty_tls());
    let mut listener = srv_t
        .listen_tcp(8080)
        .await
        .unwrap_or_else(|e| panic!("listen: {e}"));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let data = Arc::clone(&data);
            let requests = Arc::clone(&requests);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                requests.fetch_add(1, Ordering::AcqRel);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_ascii_lowercase();
                let range = req
                    .lines()
                    .find_map(|l| l.strip_prefix("range: bytes="))
                    .and_then(|r| r.trim().split_once('-'))
                    .and_then(|(a, b)| Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?)));
                let Some((start, end)) = range else {
                    return;
                };
                if req.contains("/missing") {
                    let _ = write_exact(
                        &mut *s,
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                    let _ = s.shutdown().await;
                    return;
                }
                let body = data.get(start..=end).unwrap_or(&[]);
                let head = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len(),
                    body.len()
                );
                let _ = write_exact(&mut *s, head.as_bytes()).await;
                let _ = write_exact(&mut *s, body).await;
                let _ = s.shutdown().await;
            });
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capped_web_seed_fetch_is_throttled_by_global_and_torrent_buckets() {
    const URL: &str = "http://ws.example.org:8080/ws.bin";
    let harness = SimNetHarness::new(0x5219_0019);
    let clock = harness.clock();
    let (meta, files) = build_v1_torrent("ws.bin", 16_384, &[("ws.bin", 19, 4 * 16_384)], &[URL]);
    let data = Arc::new(files.first().map(|f| f.1.clone()).unwrap_or_default());
    let requests = Arc::new(AtomicUsize::new(0));
    let server = spawn_range_server(&harness, Arc::clone(&data), Arc::clone(&requests)).await;

    harness.add_interface("ws-cli", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 61))]);
    let cli_t: Arc<dyn NetTransport> =
        Arc::new(harness.transport(clearnet_policy(), "ws-cli", empty_tls()));
    let client = WebSeedClient::new(
        cli_t,
        empty_tls(),
        PrivacyPolicy::default(),
        WebSeedConfig::default(),
    )
    .with_allow_insecure_http(true);

    let tid = TorrentId(19);
    let limiter = SessionRateLimiter::new(Arc::new(clock.clone()));
    // 16 KiB/s globally: the bucket starts with exactly one 16 KiB piece worth of tokens.
    limiter.set_global_limits_bps(16_384, 0);
    let bucket = limiter.for_torrent(tid);
    let meta = Arc::new(meta);
    let piece = |i: usize| -> Vec<u8> {
        let start = i.saturating_mul(16_384);
        data.get(start..start.saturating_add(16_384))
            .unwrap_or(&[])
            .to_vec()
    };

    // Piece 0 fits the initial burst and is served at once.
    let first = client
        .fetch_piece_rate_limited(URL, &meta, 0, false, &bucket)
        .await
        .unwrap_or_else(|e| panic!("first piece failed: {e}"));
    assert_eq!(first, piece(0));
    assert_eq!(requests.load(Ordering::Acquire), 1);

    // Piece 1 has to wait for a full second of refill; no request goes out before that.
    let second = {
        let (client, meta, bucket) = (client.clone(), Arc::clone(&meta), bucket.clone());
        tokio::spawn(async move {
            client
                .fetch_piece_rate_limited(URL, &meta, 1, false, &bucket)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(60)).await;
    clock.advance_ms(500);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !second.is_finished(),
        "a capped web-seed fetch completed without waiting for tokens"
    );
    assert_eq!(
        requests.load(Ordering::Acquire),
        1,
        "the HTTP request must not be issued before its bytes are reserved"
    );
    clock.advance_ms(600);
    assert!(
        wait_for(|| second.is_finished()).await,
        "fetch never resumed"
    );
    let second = second
        .await
        .unwrap_or_else(|e| panic!("join failed: {e}"))
        .unwrap_or_else(|e| panic!("second piece failed: {e}"));
    assert_eq!(second, piece(1));
    assert_eq!(requests.load(Ordering::Acquire), 2);

    // The per-torrent bucket throttles too, even with the global limit lifted.
    limiter.set_global_limits_bps(0, 0);
    limiter.set_torrent_limits_bps(tid, 16_384, 0);
    let third = client
        .fetch_piece_rate_limited(URL, &meta, 2, false, &bucket)
        .await
        .unwrap_or_else(|e| panic!("third piece failed: {e}"));
    assert_eq!(third, piece(2));
    let fourth = {
        let (client, meta, bucket) = (client.clone(), Arc::clone(&meta), bucket.clone());
        tokio::spawn(async move {
            client
                .fetch_piece_rate_limited(URL, &meta, 3, false, &bucket)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !fourth.is_finished(),
        "the per-torrent download limit did not throttle the web seed"
    );
    clock.advance_ms(1_100);
    assert!(
        wait_for(|| fourth.is_finished()).await,
        "fetch never resumed"
    );
    let fourth = fourth
        .await
        .unwrap_or_else(|e| panic!("join failed: {e}"))
        .unwrap_or_else(|e| panic!("fourth piece failed: {e}"));
    assert_eq!(fourth, piece(3));

    // A fetch that fails gives its reservation back.
    limiter.set_torrent_limits_bps(tid, 0, 0);
    limiter.set_global_limits_bps(64 * 1_024, 0);
    let before = bucket.try_acquire_dl(64 * 1024 * 1024).unwrap_or(0);
    bucket.refund_dl(before);
    assert!(before >= 16_384);
    assert!(
        client
            .fetch_piece_rate_limited(
                "http://ws.example.org:8080/missing.bin",
                &meta,
                0,
                false,
                &bucket
            )
            .await
            .is_err()
    );
    let after = bucket.try_acquire_dl(64 * 1024 * 1024).unwrap_or(0);
    bucket.refund_dl(after);
    assert_eq!(after, before, "a failed fetch must refund its reservation");

    server.abort();
}

fn is_policy_rejection(err: &CoreError, needle: &str) -> bool {
    matches!(err, CoreError::Net(NetError::PolicyRejected(msg)) if msg.contains(needle))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn magnet_origin_web_seeds_are_refused_by_default_and_allowed_by_policy() {
    const URL: &str = "http://ws.example.org:8080/ws.bin";
    const MAGNET_REFUSAL: &str = "magnet";

    // The origin is recorded on the swarm: a `.torrent` file is trusted, a magnet link and a
    // torrent restored from saved state (whose origin is not persisted) are not.
    let (meta, _) = build_v1_torrent("ws.bin", 16_384, &[("ws.bin", 19, 2 * 16_384)], &[URL]);
    let identity = |n: u64| SwarmIdentity {
        id: TorrentId(n),
        generation: 1,
        local_peer_id: PeerId([3_u8; 20]),
        save_path: "/sim/origin".to_owned(),
    };
    let (from_file, _) = TorrentSwarm::from_metainfo(
        identity(1),
        meta.clone(),
        None,
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("swarm init failed: {e}"));
    assert!(!from_file.web_seeds_from_magnet());
    assert!(from_file.is_listed_web_seed(URL));
    assert!(!from_file.is_listed_web_seed("http://evil.example.org/ws.bin"));
    let (mut restored, _) = TorrentSwarm::from_metainfo(
        identity(2),
        meta.clone(),
        Some(&all_have_resume(TorrentId(2), &meta, "/sim/origin")),
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("swarm init failed: {e}"));
    assert!(restored.web_seeds_from_magnet());
    restored.set_web_seeds_from_magnet(false);
    assert!(!restored.web_seeds_from_magnet());
    let magnet = bt_metainfo::parse_magnet_uri(
        "magnet:?xt=urn:btih:7777777777777777777777777777777777777777&ws=http%3A%2F%2Fws.example.org%3A8080%2Fws.bin",
    )
    .unwrap_or_else(|e| panic!("magnet parse failed: {e}"));
    let (from_magnet, _) = TorrentSwarm::from_magnet(
        identity(3),
        magnet,
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    );
    assert!(from_magnet.web_seeds_from_magnet());

    // End to end through the session and shard: the real origin reaches the web-seed policy.
    for (allow_magnet, seed) in [(false, 0x51_u64), (true, 0x52)] {
        let harness = SimNetHarness::new(0x5219_0015 ^ seed);
        let clock = harness.clock();
        let (session, _disk, _backend) = spawn_node(
            &harness,
            &clock,
            ("ws0", IpAddr::V4(Ipv4Addr::new(93, 184, 216, 70)), "/ws"),
            &[],
            OutboundTransportPreference::Tcp,
            seed,
            |opts| opts.allow_magnet_webseeds = allow_magnet,
        )
        .await;

        // Added from a `.torrent` file: never subject to the magnet policy.
        let file_tid = TorrentId(100);
        session
            .add_torrent(file_tid, "/ws", meta.clone(), Vec::new(), None)
            .await
            .unwrap_or_else(|e| panic!("add failed: {e}"));
        let err = session
            .fetch_webseed_piece(file_tid, URL, 0)
            .await
            .err()
            .unwrap_or_else(|| panic!("plaintext web seed must still be refused"));
        assert!(
            !is_policy_rejection(&err, MAGNET_REFUSAL),
            "a .torrent-origin web seed hit the magnet policy: {err}"
        );

        // Restored from saved state: treated as magnet-origin.
        let restored_tid = TorrentId(101);
        let (other_meta, _) =
            build_v1_torrent("ws2.bin", 16_384, &[("ws2.bin", 23, 2 * 16_384)], &[URL]);
        let resume = all_have_resume(restored_tid, &other_meta, "/ws");
        session
            .add_torrent_with_resume(
                restored_tid,
                "/ws",
                other_meta,
                Some(resume),
                Vec::new(),
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("add restored failed: {e}"));
        let err = session
            .fetch_webseed_piece(restored_tid, URL, 0)
            .await
            .err()
            .unwrap_or_else(|| panic!("plaintext web seed must still be refused"));
        assert_eq!(
            is_policy_rejection(&err, MAGNET_REFUSAL),
            !allow_magnet,
            "allow_magnet_webseeds={allow_magnet} but the fetch ended with: {err}"
        );
        session.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn web_seed_url_outside_the_torrents_own_list_is_refused() {
    const LISTED: &str = "http://ws.example.org:8080/ws.bin";
    const NOT_LISTED: &str = "not one of this torrent's web seeds";
    let harness = SimNetHarness::new(0x5219_0016);
    let clock = harness.clock();
    let (session, _disk, _backend) = spawn_node(
        &harness,
        &clock,
        ("ws1", IpAddr::V4(Ipv4Addr::new(93, 184, 216, 71)), "/ws"),
        &[],
        OutboundTransportPreference::Tcp,
        0x61,
        // Even with magnet web seeds allowed, the list check stands.
        |opts| opts.allow_magnet_webseeds = true,
    )
    .await;
    let (meta, _) = build_v1_torrent("ws.bin", 16_384, &[("ws.bin", 19, 2 * 16_384)], &[LISTED]);
    let tid = TorrentId(200);
    session
        .add_torrent(tid, "/ws", meta, Vec::new(), None)
        .await
        .unwrap_or_else(|e| panic!("add failed: {e}"));

    for url in [
        "http://ws.example.org:8080/other.bin",
        "http://evil.example.org:8080/ws.bin",
        "https://ws.example.org:8080/ws.bin",
        "http://127.0.0.1:9/ws.bin",
    ] {
        let err = session
            .fetch_webseed_piece(tid, url, 0)
            .await
            .err()
            .unwrap_or_else(|| panic!("{url} must be refused"));
        assert!(
            is_policy_rejection(&err, NOT_LISTED),
            "{url} was not refused by the web-seed list check: {err}"
        );
    }

    // The torrent's own URL gets past the list check (and is then refused for being plaintext).
    let err = session
        .fetch_webseed_piece(tid, LISTED, 0)
        .await
        .err()
        .unwrap_or_else(|| panic!("plaintext web seed must still be refused"));
    assert!(
        !is_policy_rejection(&err, NOT_LISTED),
        "the torrent's own web seed was refused as unlisted: {err}"
    );
    session.shutdown().await;
}
