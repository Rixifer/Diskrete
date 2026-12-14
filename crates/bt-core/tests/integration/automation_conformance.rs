//! Conformance suite for built-in declarative automation (`bt-core::automation`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bt_bencode::BencodeValue;
use bt_core::{
    AltSpeedScheduler, AutomationError, AutomationManager, BandwidthLimits, CategoryConfig,
    DiskSpacePolicy, OsDiskSpaceProbe, QueueConfig, RssAutoDownloader, RssConfig, RssEpisodeFilter,
    RssFeedConfig, RssRule, SessionConfig, SessionHandle, SessionOptions, SessionSupervisor,
    SimDiskSpaceProbe, SwarmDisk, TorrentMetadataUpdate, WatchFolderOutcomeKind, WatchFolderRule,
    WatchFolderScanner, extract_season_episode, parse_rss_or_atom, verify_pre_start_disk_space,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_metainfo::{TorrentId, TorrentMetainfo, parse_torrent};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness,
    StrictTlsConfig, TransportStream,
};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage};
use bt_state::EphemeralStateStore;
use sha1::{Digest as _, Sha1};

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

async fn write_all_stream(stream: &mut dyn TransportStream, mut data: &[u8]) {
    while !data.is_empty() {
        let Ok(n) = stream.write(data).await else {
            break;
        };
        if n == 0 {
            break;
        }
        data = data.get(n..).unwrap_or(&[]);
    }
}

fn empty_tls() -> StrictTlsConfig {
    must(StrictTlsConfig::with_custom_roots(Vec::new()), "empty tls")
}

fn build_v1_torrent_bytes(name: &str, seed_byte: u8, payload_len: usize) -> Vec<u8> {
    let data = vec![seed_byte; payload_len];
    let piece_len = 16_384_usize;
    let mut pieces = Vec::new();
    for ch in data.chunks(piece_len) {
        let digest: [u8; 20] = Sha1::digest(ch).into();
        pieces.extend_from_slice(&digest);
    }

    let mut info = BTreeMap::new();
    info.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(payload_len).unwrap_or(0)),
    );
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::try_from(piece_len).unwrap_or(16_384)),
    );
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));

    let mut root = BTreeMap::new();
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    bt_bencode::encode_value(&BencodeValue::Dict(root))
}

fn parse_v1(raw: &[u8]) -> TorrentMetainfo {
    must(parse_torrent(raw), "parse generated torrent")
}

async fn spawn_sim_session(
    harness: &SimNetHarness,
    clock: &SimClock,
    if_name: &str,
    bind_ip: IpAddr,
    mounted_roots: &[&str],
    initial_files: &[(&str, &str, &[u8])],
    seed: u64,
) -> (SessionHandle, Arc<BtDiskEngine>, Arc<SimStorageBackend>) {
    harness.add_interface(if_name, vec![bind_ip]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        if_name,
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), seed);
    for root in mounted_roots {
        sim_disk.set_mounted(root, true);
    }
    for &(root, rel_path, content) in initial_files {
        let _ = sim_disk.write_at(root, rel_path, 0, content);
        let _ = sim_disk.fsync_all(root);
    }
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::clone(&backend) as Arc<dyn bt_disk::StorageBackend>,
        Arc::clone(&clock_dyn),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 4,
            max_connections: 32,
            max_half_open: 16,
            ..SessionConfig::default()
        },
        empty_tls(),
    );
    opts.listen_port = 0;
    opts.enable_dht = false;
    opts.rng_seed = Some(seed);

    let handle = must(
        SessionSupervisor::start(
            opts,
            clock_dyn,
            transport,
            Arc::clone(&disk) as Arc<dyn SwarmDisk>,
            state,
        )
        .await,
        "SessionSupervisor::start",
    );
    (handle, disk, backend)
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir =
        std::env::temp_dir().join(format!("bt-s12-auto-{tag}-{}-{nonce}", std::process::id()));
    must(std::fs::create_dir_all(&dir), "create temp dir");
    dir
}

#[tokio::test]
async fn categories_multi_tags_and_auto_tmm_atomic_relocation() {
    let harness = SimNetHarness::new(0xC47E_0001);
    let clock = SimClock::new();
    let payload = vec![0x5Au8; 16_384];
    let raw = build_v1_torrent_bytes("linux-iso.bin", 0x5A, payload.len());
    let meta = parse_v1(&raw);

    let (session, _disk, _backend) = spawn_sim_session(
        &harness,
        &clock,
        "lo0",
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)),
        &["/downloads", "/movies", "/archive"],
        &[("/downloads", "linux-iso.bin", &payload)],
        0xD15C_0001,
    )
    .await;

    let tid = TorrentId(10);
    must(
        session
            .add_torrent(tid, "/downloads", meta, Vec::new(), None)
            .await,
        "add_torrent",
    );

    let mgr = AutomationManager::new(Arc::new(SimDiskSpaceProbe::new(Some(100_000_000))));
    let _ = must(
        mgr.set_default_save_path("/downloads", Some(false)),
        "set default",
    );
    let _ = must(
        mgr.upsert_category(CategoryConfig {
            name: "movies".to_owned(),
            save_path: "/movies".to_owned(),
            temp_path: None,
        }),
        "upsert movies category",
    );

    // Record initial torrent metadata and check tag sanitization + deduplication.
    let mut initial_tags = std::collections::BTreeSet::new();
    initial_tags.insert("4K".to_owned());
    initial_tags.insert("  linux  ".to_owned());
    must(
        mgr.record_added_metadata(tid, None, initial_tags, false, "/downloads"),
        "record_added_metadata",
    );

    // Assigning category + enabling auto_tmm computes relocation target "/movies".
    let (updated_meta, relocate_to) = must(
        mgr.update_torrent_metadata(
            tid,
            "/downloads",
            TorrentMetadataUpdate {
                category: Some(Some("movies".to_owned())),
                add_tags: vec!["hdr".to_owned(), "4K".to_owned()],
                auto_tmm: Some(true),
                ..TorrentMetadataUpdate::default()
            },
        ),
        "update_torrent_metadata",
    );
    assert_eq!(updated_meta.category.as_deref(), Some("movies"));
    assert_eq!(relocate_to.as_deref(), Some("/movies"));
    assert!(updated_meta.tags.contains("4K"));
    assert!(updated_meta.tags.contains("linux"));
    assert!(updated_meta.tags.contains("hdr"));

    let target = relocate_to.unwrap_or_default();
    must(
        session.move_storage(tid, target.clone()).await,
        "move_storage",
    );
    mgr.record_relocation_committed(tid, Some("/downloads".to_owned()), target);

    let Some(snap) = session.torrent_status(tid).await else {
        panic!("missing status after move");
    };
    assert_eq!(snap.save_path, "/movies");
    let relocated_bytes = must(
        session.read_torrent_slice(tid, 0, 0, 16).await,
        "read slice after move",
    );
    assert_eq!(Some(relocated_bytes.as_slice()), payload.get(..16));

    // Updating the category save_path triggers Auto-TMM relocation list for auto_tmm == true.
    let relocations = must(
        mgr.upsert_category(CategoryConfig {
            name: "movies".to_owned(),
            save_path: "/archive".to_owned(),
            temp_path: None,
        }),
        "update category path",
    );
    assert_eq!(relocations, vec![(tid, "/archive".to_owned())]);
    must(
        session.move_storage(tid, "/archive").await,
        "second move_storage",
    );
    mgr.record_relocation_committed(tid, Some("/movies".to_owned()), "/archive".to_owned());

    let Some(snap2) = session.torrent_status(tid).await else {
        panic!("missing status after second move");
    };
    assert_eq!(snap2.save_path, "/archive");
    assert_eq!(mgr.relocations().len(), 2);

    session.shutdown().await;
}

#[test]
fn pre_start_disk_space_sufficient_fail_closed_and_os_probe() {
    let probe = SimDiskSpaceProbe::new(Some(10_000));
    probe.set_available_bytes("/full", 4_999_999);
    probe.set_available_bytes("/ok", 5_000_000);

    let policy = DiskSpacePolicy {
        pre_start_space_check: true,
        min_free_space_reserve_bytes: 1_000_000,
    };

    assert!(
        verify_pre_start_disk_space(&probe, std::path::Path::new("/ok"), 4_000_000, &policy)
            .is_ok()
    );

    let err =
        verify_pre_start_disk_space(&probe, std::path::Path::new("/full"), 4_000_000, &policy);
    assert!(matches!(
        err,
        Err(AutomationError::InsufficientDiskSpace {
            available_bytes: 4_999_999,
            required_bytes: 5_000_000,
            ..
        })
    ));

    // Arithmetic saturation boundary check: u64::MAX must never panic.
    let huge_err =
        verify_pre_start_disk_space(&probe, std::path::Path::new("/ok"), u64::MAX - 10, &policy);
    assert!(matches!(
        huge_err,
        Err(AutomationError::InsufficientDiskSpace {
            required_bytes: u64::MAX,
            ..
        })
    ));

    // OS probe walking up from non-existent nested path under temp_dir succeeds cleanly.
    let temp_base = make_temp_dir("disk-probe");
    let nested = temp_base.join("does-not-exist-a").join("does-not-exist-b");
    let os_bytes = must(
        bt_core::DiskSpaceProbe::available_bytes(&OsDiskSpaceProbe, &nested),
        "OsDiskSpaceProbe",
    );
    assert!(os_bytes > 0);
    let _ = std::fs::remove_dir_all(&temp_base);
}

#[tokio::test]
async fn watch_folder_atomic_intake_corrupt_and_duplicate_idempotency() {
    let harness = SimNetHarness::new(0x4A7C_0002);
    let clock = SimClock::new();
    let temp = make_temp_dir("watch");
    let watch_del_dir = temp.join("watch_delete");
    let watch_rename_dir = temp.join("watch_rename");
    let watch_full_dir = temp.join("watch_full");
    must(std::fs::create_dir_all(&watch_del_dir), "mkdir del");
    must(std::fs::create_dir_all(&watch_rename_dir), "mkdir rename");
    must(std::fs::create_dir_all(&watch_full_dir), "mkdir full");

    let (session, _disk, _backend) = spawn_sim_session(
        &harness,
        &clock,
        "lo0",
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)),
        &["/downloads", "/full_root"],
        &[],
        0x4A7C_0003,
    )
    .await;

    let probe = Arc::new(SimDiskSpaceProbe::new(Some(100_000_000)));
    probe.set_available_bytes("/full_root", 128);
    let mgr = AutomationManager::new(probe);
    mgr.set_disk_space_policy(DiskSpacePolicy {
        pre_start_space_check: true,
        min_free_space_reserve_bytes: 1_024,
    });
    let _ = must(
        mgr.upsert_category(CategoryConfig {
            name: "distros".to_owned(),
            save_path: "/downloads".to_owned(),
            temp_path: None,
        }),
        "cat distros",
    );
    must(
        mgr.set_watch_rules(vec![
            WatchFolderRule {
                dir: watch_del_dir.clone(),
                default_save_path: "/downloads".to_owned(),
                category: Some("distros".to_owned()),
                tags: ["watch".to_owned()].into_iter().collect(),
                paused: true,
                delete_after_add: true,
                processed_suffix: ".added".to_owned(),
                sequential: false,
            },
            WatchFolderRule {
                dir: watch_rename_dir.clone(),
                default_save_path: "/downloads".to_owned(),
                category: None,
                tags: Default::default(),
                paused: true,
                delete_after_add: false,
                processed_suffix: ".imported".to_owned(),
                sequential: false,
            },
            WatchFolderRule {
                dir: watch_full_dir.clone(),
                default_save_path: "/full_root".to_owned(),
                category: None,
                tags: Default::default(),
                paused: false,
                delete_after_add: true,
                processed_suffix: ".added".to_owned(),
                sequential: false,
            },
        ]),
        "set_watch_rules",
    );

    let valid_torrent_bytes = build_v1_torrent_bytes("debian.iso", 0x33, 32_768);
    let valid_path = watch_del_dir.join("01_valid.torrent");
    let dup_path = watch_del_dir.join("02_dup.torrent");
    let corrupt_bytes = b"not-valid-bencode-or-torrent".to_vec();
    let corrupt_path = watch_del_dir.join("03_corrupt.torrent");
    let magnet_path = watch_rename_dir.join("04_sample.magnet");
    let full_bytes = build_v1_torrent_bytes("too-big.iso", 0x44, 32_768);
    let full_path = watch_full_dir.join("05_nospace.torrent");

    must(
        std::fs::write(&valid_path, &valid_torrent_bytes),
        "write valid",
    );
    must(std::fs::write(&dup_path, &valid_torrent_bytes), "write dup");
    must(
        std::fs::write(&corrupt_path, &corrupt_bytes),
        "write corrupt",
    );
    must(
        std::fs::write(
            &magnet_path,
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Sample",
        ),
        "write magnet",
    );
    must(std::fs::write(&full_path, &full_bytes), "write full");

    let report = WatchFolderScanner::scan_once(&session, &mgr).await;
    assert_eq!(report.added, 2);
    assert_eq!(report.duplicates, 1);
    assert_eq!(report.failed, 2);

    // Valid torrent and duplicate were cleaned up after committed session adds.
    assert!(!valid_path.exists());
    assert!(!dup_path.exists());
    // Magnet rule renamed file after committed add.
    assert!(!magnet_path.exists());
    assert!(watch_rename_dir.join("04_sample.magnet.imported").exists());

    // Hard atomicity invariant: corrupt & disk-space-rejected files remain completely untouched!
    assert_eq!(
        must(std::fs::read(&corrupt_path), "read corrupt"),
        corrupt_bytes
    );
    assert_eq!(must(std::fs::read(&full_path), "read full"), full_bytes);
    assert!(
        report.outcomes.iter().any(|o| {
            o.kind == WatchFolderOutcomeKind::ParseFailed && o.file_path == corrupt_path
        })
    );
    assert!(report.outcomes.iter().any(|o| {
        o.kind == WatchFolderOutcomeKind::DiskSpaceRejected && o.file_path == full_path
    }));

    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&temp);
}

#[tokio::test]
async fn rss_auto_downloader_rss2_atom_xxe_regex_episode_and_dedup() {
    // Pure XML & XXE security checks first.
    let xxe_xml = br#"<?xml version="1.0"?>
        <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
        <rss version="2.0"><channel><item><title>&xxe;</title></item></channel></rss>"#;
    let xxe_err = parse_rss_or_atom(xxe_xml, 1024 * 1024);
    assert!(matches!(
        xxe_err,
        Err(AutomationError::UnsafeXmlRejected(_))
    ));

    let entity_err = parse_rss_or_atom(b"<!ENTITY lol \"lol\">", 1024);
    assert!(matches!(
        entity_err,
        Err(AutomationError::UnsafeXmlRejected(_))
    ));

    let oversized_err = parse_rss_or_atom(b"<rss></rss>", 4);
    assert!(matches!(
        oversized_err,
        Err(AutomationError::FeedTooLarge { .. })
    ));

    assert_eq!(
        extract_season_episode("Ubuntu.Show.S02E05.1080p"),
        Some((Some(2), 5))
    );
    let ep_filter = must(RssEpisodeFilter::parse("S02E03-E07"), "episode filter");
    assert!(ep_filter.matches_title("Ubuntu.Show.S02E05.1080p"));
    assert!(!ep_filter.matches_title("Ubuntu.Show.S02E08.1080p"));
    assert!(!ep_filter.matches_title("Ubuntu.Show.S03E05.1080p"));

    // Simulated compartment network + two feed HTTP servers over SimNetHarness.
    let harness = SimNetHarness::new(0x8550_0001);
    let clock = SimClock::new();
    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
    let rss_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let atom_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35));
    harness.add_interface("vpn0", vec![client_ip]);
    harness.add_interface("rss0", vec![rss_ip]);
    harness.add_interface("atom0", vec![atom_ip]);
    harness.add_dns_record("feed.example.org", vec![rss_ip]);
    harness.add_dns_record("atom.example.org", vec![atom_ip]);

    let rss_torrent = Arc::new(build_v1_torrent_bytes(
        "Ubuntu.Show.S02E05.1080p",
        0x77,
        16_384,
    ));
    let rss_t = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "rss0",
        empty_tls(),
    );
    let mut rss_listener = must(rss_t.listen_tcp(8080).await, "listen rss");
    let rss_hits = Arc::new(AtomicUsize::new(0));
    let rss_hits_srv = Arc::clone(&rss_hits);
    let rss_torrent_srv = Arc::clone(&rss_torrent);
    let rss_srv = tokio::spawn(async move {
        let xml = concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<rss version="2.0"><channel><title>Linux Releases</title>"#,
            r#"<item><title>Ubuntu.Show.S02E05.1080p &amp; Verified</title>"#,
            r#"<guid>rss-guid-ep05</guid>"#,
            r#"<enclosure url="http://feed.example.org:8080/ep05.torrent" type="application/x-bittorrent"/></item>"#,
            r#"<item><title>Ubuntu.Show.S02E05.CAM</title>"#,
            r#"<guid>rss-guid-cam</guid>"#,
            r#"<link>http://feed.example.org:8080/cam.torrent</link></item>"#,
            r#"<item><title>Ubuntu.Show.S03E01.1080p</title>"#,
            r#"<guid>rss-guid-s03</guid>"#,
            r#"<link>http://feed.example.org:8080/s03.torrent</link></item>"#,
            r#"</channel></rss>"#
        );
        while let Ok((mut stream, _)) = rss_listener.accept().await {
            let mut buf = [0_u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
            let (ctype, body): (&str, Vec<u8>) = if req_text.contains("GET /ep05.torrent") {
                ("application/x-bittorrent", rss_torrent_srv.as_ref().clone())
            } else {
                rss_hits_srv.fetch_add(1, Ordering::Relaxed);
                ("application/rss+xml", xml.as_bytes().to_vec())
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            write_all_stream(&mut *stream, hdr.as_bytes()).await;
            write_all_stream(&mut *stream, &body).await;
            let _ = stream.shutdown().await;
        }
    });

    let atom_t = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "atom0",
        empty_tls(),
    );
    let mut atom_listener = must(atom_t.listen_tcp(8080).await, "listen atom");
    let atom_srv = tokio::spawn(async move {
        let atom = concat!(
            r#"<?xml version="1.0" encoding="utf-8"?>"#,
            r#"<feed xmlns="http://www.w3.org/2005/Atom"><title>Atom Feed</title>"#,
            r#"<entry><title>Fedora.Live.S02E06.1080p</title><id>atom-guid-ep06</id>"#,
            r#"<link rel="enclosure" href="magnet:?xt=urn:btih:1111111111111111111111111111111111111111&amp;dn=Fedora"/>"#,
            r#"</entry></feed>"#
        );
        while let Ok((mut stream, _)) = atom_listener.accept().await {
            let mut buf = [0_u8; 4096];
            let _ = stream.read(&mut buf).await;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/atom+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                atom.len()
            );
            write_all_stream(&mut *stream, hdr.as_bytes()).await;
            write_all_stream(&mut *stream, atom.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let (session, _disk, _backend) = spawn_sim_session(
        &harness,
        &clock,
        "vpn0",
        client_ip,
        &["/downloads", "/tv"],
        &[],
        0x8550_0002,
    )
    .await;

    let mgr = AutomationManager::new(Arc::new(SimDiskSpaceProbe::new(Some(100_000_000))));
    let _ = must(
        mgr.upsert_category(CategoryConfig {
            name: "tv".to_owned(),
            save_path: "/tv".to_owned(),
            temp_path: None,
        }),
        "cat tv",
    );
    must(
        mgr.set_rss_config(
            vec![
                RssFeedConfig {
                    url: "http://feed.example.org:8080/feed.xml".to_owned(),
                    name: Some("RSS2".to_owned()),
                    enabled: true,
                    refresh_interval_secs: 60,
                },
                RssFeedConfig {
                    url: "http://atom.example.org:8080/atom.xml".to_owned(),
                    name: Some("Atom".to_owned()),
                    enabled: true,
                    refresh_interval_secs: 60,
                },
            ],
            vec![RssRule {
                id: "shows-1080p".to_owned(),
                name: "Linux 1080p".to_owned(),
                enabled: true,
                feed_urls: Vec::new(),
                must_contain: r"(Ubuntu|Fedora)\..*1080p".to_owned(),
                must_not_contain: r"\bCAM\b".to_owned(),
                use_regex: true,
                ignore_case: true,
                episode_filter: Some("S02E05-E06".to_owned()),
                save_path: None,
                category: Some("tv".to_owned()),
                tags: ["rss".to_owned(), "hd".to_owned()].into_iter().collect(),
                add_paused: true,
                auto_tmm: true,
            }],
        ),
        "set_rss_config",
    );

    let client_transport = Arc::new(harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "vpn0".to_owned(),
            address_family: AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "vpn0",
        empty_tls(),
    ));
    let mut downloader = RssAutoDownloader::new(client_transport, RssConfig::default());

    // Verify SSRF blocks loopback inside NetTransport/WebSeedClient.
    let ssrf_err = downloader
        .fetch_feed("http://127.0.0.1:8080/feed.xml")
        .await;
    assert!(ssrf_err.is_err());

    // Poll 1 adds exactly the 2 matched items (ep05 from RSS 2.0 + ep06 magnet from Atom).
    let report1 = downloader.poll_once(&session, &mgr).await;
    assert_eq!(report1.feeds_polled, 2);
    assert_eq!(report1.matched, 2);
    assert_eq!(
        report1.added_torrents.len(),
        2,
        "errors: {:?}",
        report1.errors
    );
    assert!(downloader.has_seen_guid("rss-guid-ep05"));
    assert!(downloader.has_seen_guid("atom-guid-ep06"));
    for &tid_u64 in &report1.added_torrents {
        let meta = mgr.torrent_metadata(TorrentId(tid_u64));
        assert_eq!(
            meta.as_ref().and_then(|m| m.category.as_deref()),
            Some("tv")
        );
        assert!(meta.as_ref().is_some_and(|m| m.tags.contains("rss")));
    }

    // Poll 2 on identical feeds must NOT double-add either GUID.
    let report2 = downloader.poll_once(&session, &mgr).await;
    assert_eq!(report2.added_torrents.len(), 0);
    assert!(report2.skipped_seen >= 2);
    assert_eq!(rss_hits.load(Ordering::Relaxed), 2);

    rss_srv.abort();
    atom_srv.abort();
    session.shutdown().await;
}

#[test]
fn alt_speed_scheduler_full_week_10080_boundaries_and_serde() {
    let normal = BandwidthLimits {
        download_kib_s: 10_000,
        upload_kib_s: 2_000,
    };
    let alt = BandwidthLimits {
        download_kib_s: 512,
        upload_kib_s: 128,
    };
    let mut sched = AltSpeedScheduler::new(true, normal, alt);

    // First and last valid minutes of the week (0 and 10_079).
    must(sched.set_minute(0, 0, 0, true), "minute 0");
    must(sched.set_minute(6, 23, 59, true), "minute 10079");
    assert!(sched.is_alt_active(0));
    assert!(sched.is_alt_active(10_079));
    assert!(!sched.is_alt_active(1));
    assert!(!sched.is_alt_active(10_080));
    assert!(sched.set_minute_index(10_080, true).is_err());
    assert!(sched.set_minute(7, 0, 0, true).is_err());
    assert_eq!(sched.effective_limits(0), alt);
    assert_eq!(sched.effective_limits(1), normal);
    assert_eq!(sched.effective_limits(10_079), alt);

    // Wraparound range across Saturday 22:00 through Sunday 06:00 (2h + 6h = 480 minutes).
    sched.clear_all();
    assert_eq!(sched.active_minute_count(), 0);
    must(sched.set_range(6, 22, 0, 0, 6, 0, true), "wrap range");
    assert_eq!(sched.active_minute_count(), 480);
    assert!(sched.is_alt_active(0));
    assert!(sched.is_alt_active(359));
    assert!(!sched.is_alt_active(360));
    assert!(!sched.is_alt_active(10_080_u16.saturating_sub(121)));
    assert!(sched.is_alt_active(10_080_u16.saturating_sub(120)));
    assert!(sched.is_alt_active(10_079));

    // Serde round-trip preserves exact 10,080-bit schedule.
    let encoded = must(serde_json::to_string(&sched), "serialize scheduler");
    let decoded: AltSpeedScheduler = must(serde_json::from_str(&encoded), "deserialize scheduler");
    assert_eq!(decoded, sched);

    // Manual override overrides schedule regardless of bitset state.
    let toggled = sched.toggle_manual_override(360);
    assert!(toggled);
    assert_eq!(sched.effective_limits(360), alt);
}

#[tokio::test]
async fn l3_rss_caps_fetches_per_poll_and_suppresses_poisoned_guid_after_retries() {
    let harness = SimNetHarness::new(0x8550_0033);
    let clock = SimClock::new();
    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2));
    let feed_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
    harness.add_interface("vpn0", vec![client_ip]);
    harness.add_interface("rss_srv", vec![feed_ip]);
    harness.add_dns_record("poison.example.org", vec![feed_ip]);

    let rss_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "rss_srv",
        empty_tls(),
    );
    let mut rss_listener = must(rss_tr.listen_tcp(8080).await, "rss listen");
    let item_fetches = Arc::new(AtomicUsize::new(0));
    let item_fetches_srv = Arc::clone(&item_fetches);
    let srv_task = tokio::spawn(async move {
        let mut items_xml = String::new();
        for i in 1_u32..=5 {
            items_xml.push_str(&format!(
                r#"<item><title>Ubuntu Item {i}</title><guid>poison-guid-{i}</guid><link>http://poison.example.org:8080/bad-{i}.torrent</link></item>"#,
            ));
        }
        let xml = format!(r#"<rss version="2.0"><channel>{items_xml}</channel></rss>"#);
        while let Ok((mut stream, _)) = rss_listener.accept().await {
            let mut buf = [0_u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
            if req.contains("/bad-") {
                item_fetches_srv.fetch_add(1, Ordering::Relaxed);
                let bad_body = b"not-valid-bencode";
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bad_body.len()
                );
                write_all_stream(&mut *stream, hdr.as_bytes()).await;
                write_all_stream(&mut *stream, bad_body).await;
            } else {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    xml.len()
                );
                write_all_stream(&mut *stream, hdr.as_bytes()).await;
                write_all_stream(&mut *stream, xml.as_bytes()).await;
            }
            let _ = stream.shutdown().await;
        }
    });

    let (session, _disk, _backend) = spawn_sim_session(
        &harness,
        &clock,
        "vpn0",
        client_ip,
        &["/downloads"],
        &[],
        0x8550_00F3,
    )
    .await;
    let mgr = AutomationManager::new(Arc::new(SimDiskSpaceProbe::new(Some(100_000_000))));
    must(
        mgr.set_rss_config(
            vec![RssFeedConfig {
                url: "http://poison.example.org:8080/feed.xml".to_owned(),
                name: Some("Poison".to_owned()),
                enabled: true,
                refresh_interval_secs: 60,
            }],
            vec![RssRule {
                id: "all".to_owned(),
                name: "All".to_owned(),
                enabled: true,
                feed_urls: Vec::new(),
                must_contain: "Ubuntu".to_owned(),
                must_not_contain: String::new(),
                use_regex: false,
                ignore_case: true,
                episode_filter: None,
                save_path: None,
                category: None,
                tags: Default::default(),
                add_paused: true,
                auto_tmm: false,
            }],
        ),
        "set rss",
    );

    let client_transport = Arc::new(harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "vpn0".to_owned(),
            address_family: AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "vpn0",
        empty_tls(),
    ));
    let mut downloader = RssAutoDownloader::new(
        client_transport,
        RssConfig {
            max_fetches_per_poll: 2,
            max_item_retries: 3,
            ..RssConfig::default()
        },
    );

    // Poll 1: fetch cap = 2 limits HTTP torrent fetches to items 1 & 2 only (failure count = 1).
    let r1 = downloader.poll_once(&session, &mgr).await;
    assert_eq!(item_fetches.load(Ordering::Relaxed), 2);
    assert_eq!(downloader.failure_count_for_guid("poison-guid-1"), 1);
    assert!(!r1.errors.is_empty());

    // Poll 2 & 3: failure count hits max_item_retries=3 -> poisoned items 1 & 2 marked seen/suppressed!
    let _ = downloader.poll_once(&session, &mgr).await;
    let _ = downloader.poll_once(&session, &mgr).await;
    assert!(downloader.has_seen_guid("poison-guid-1"));
    assert!(downloader.has_seen_guid("poison-guid-2"));

    // Poll 4: items 1 & 2 skipped as seen; items 3 & 4 fetched instead (max_fetches_per_poll = 2).
    let before = item_fetches.load(Ordering::Relaxed);
    let r4 = downloader.poll_once(&session, &mgr).await;
    assert_eq!(r4.skipped_seen, 2);
    assert_eq!(
        item_fetches.load(Ordering::Relaxed).saturating_sub(before),
        2
    );

    srv_task.abort();
    session.shutdown().await;
}

#[tokio::test]
async fn m16_watch_folder_scanner_ignores_symlinks_and_rejects_oversized_files() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = std::env::temp_dir().join(format!("bt_watch_m16_{}_{nonce}", std::process::id()));
    let watch_dir = base.join("watch");
    let save_dir = base.join("save");
    let _ = std::fs::create_dir_all(&watch_dir);
    let _ = std::fs::create_dir_all(&save_dir);

    let t_bytes = build_v1_torrent_bytes("valid.bin", 0x33, 16_384);
    let outside_torrent = base.join("outside.torrent");
    let _ = std::fs::write(&outside_torrent, &t_bytes);

    // Oversized .magnet file (> DEFAULT_MAX_MAGNET_FILE_BYTES) must fail before parsing.
    let huge_magnet = watch_dir.join("huge.magnet");
    let _ = std::fs::write(
        &huge_magnet,
        vec![b'A'; bt_core::DEFAULT_MAX_MAGNET_FILE_BYTES + 128],
    );

    // Symlink inside watch directory must not be scanned/consumed.
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(&outside_torrent, watch_dir.join("trap.torrent"));
    }

    let harness = SimNetHarness::new(0x8550_0016);
    let clock = SimClock::new();
    let save_str = save_dir.to_string_lossy().into_owned();
    let (session, _disk, _backend) = spawn_sim_session(
        &harness,
        &clock,
        "eth0",
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        &[save_str.as_str()],
        &[],
        0x8550_0116,
    )
    .await;
    let mgr = AutomationManager::new(Arc::new(SimDiskSpaceProbe::new(Some(100_000_000))));
    must(
        mgr.set_watch_rules(vec![WatchFolderRule {
            dir: watch_dir.clone(),
            default_save_path: save_str,
            category: None,
            tags: Default::default(),
            delete_after_add: true,
            processed_suffix: ".added".to_owned(),
            paused: true,
            sequential: false,
        }]),
        "add watch rule",
    );

    let rep = WatchFolderScanner::scan_once(&session, &mgr).await;
    assert_eq!(rep.added, 0);
    assert_eq!(rep.failed, 1, "huge.magnet must fail bounded read");
    assert!(
        outside_torrent.exists(),
        "outside symlink target must remain untouched"
    );

    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn rss_pool_isolates_feeds_unpools_torrent_items_and_clears() {
    let harness = SimNetHarness::new(0x8550_F3E1);
    let clock = SimClock::new();
    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 91, 0, 2));
    let feed_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91));
    harness.add_interface("vpn0", vec![client_ip]);
    harness.add_interface("rss_srv", vec![feed_ip]);
    harness.add_dns_record("feeds.example.org", vec![feed_ip]);

    let rss_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "rss_srv",
        empty_tls(),
    );
    let mut rss_listener = must(rss_tr.listen_tcp(8080).await, "rss listen");
    let feed_accepts = Arc::new(AtomicUsize::new(0));
    let torrent_conn_close_seen = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&feed_accepts);
    let close_seen_srv = Arc::clone(&torrent_conn_close_seen);
    let torrent_bytes = Arc::new(build_v1_torrent_bytes("rss-iso.bin", 0x55, 16_384));
    let torrent_c = Arc::clone(&torrent_bytes);

    let srv_task = tokio::spawn(async move {
        let feed_a_xml = br#"<rss version="2.0"><channel><item><title>Show One S01E01</title><guid>g-a1</guid><link>http://feeds.example.org:8080/item-a.torrent</link></item></channel></rss>"#;
        let feed_b_xml = br#"<rss version="2.0"><channel><item><title>Show Two S01E01</title><guid>g-b1</guid><link>http://feeds.example.org:8080/item-b.torrent</link></item></channel></rss>"#;
        while let Ok((mut stream, _)) = rss_listener.accept().await {
            accepts_srv.fetch_add(1, Ordering::Relaxed);
            let t_bytes = Arc::clone(&torrent_c);
            let close_c = Arc::clone(&close_seen_srv);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let path = req
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("");
                    if path.contains("/item-") {
                        if req.to_ascii_lowercase().contains("connection: close") {
                            close_c.fetch_add(1, Ordering::Relaxed);
                        }
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            t_bytes.len()
                        );
                        write_all_stream(&mut *stream, hdr.as_bytes()).await;
                        write_all_stream(&mut *stream, &t_bytes).await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        break;
                    }
                    let body: &[u8] = if path.contains("/feed-a") {
                        feed_a_xml
                    } else {
                        feed_b_xml
                    };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        body.len()
                    );
                    write_all_stream(&mut *stream, hdr.as_bytes()).await;
                    write_all_stream(&mut *stream, body).await;
                    let _ = stream.flush().await;
                }
            });
        }
    });

    let (session, _disk, _backend) = spawn_sim_session(
        &harness,
        &clock,
        "vpn0",
        client_ip,
        &["/downloads"],
        &[],
        0x8550_F3E2,
    )
    .await;
    let mgr = AutomationManager::new(Arc::new(SimDiskSpaceProbe::new(Some(100_000_000))));
    must(
        mgr.set_rss_config(
            vec![RssFeedConfig {
                url: "http://feeds.example.org:8080/feed-a.xml".to_owned(),
                name: Some("FeedA".to_owned()),
                enabled: true,
                refresh_interval_secs: 60,
            }],
            vec![RssRule {
                id: "rule-a".to_owned(),
                name: "RuleA".to_owned(),
                enabled: true,
                feed_urls: Vec::new(),
                must_contain: "Show".to_owned(),
                must_not_contain: String::new(),
                use_regex: false,
                ignore_case: false,
                episode_filter: None,
                category: None,
                tags: Default::default(),
                save_path: Some("/downloads".to_owned()),
                auto_tmm: false,
                add_paused: true,
            }],
        ),
        "set rss config",
    );

    let client_tr = Arc::new(harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "vpn0".to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "vpn0",
        empty_tls(),
    ));
    let mut downloader = RssAutoDownloader::new(client_tr, RssConfig::default());

    // Fetching Feed A twice reuses its per-feed pooled socket, and polling downloads item via Connection: close.
    let items_a1 = must(
        downloader
            .fetch_feed("http://feeds.example.org:8080/feed-a.xml")
            .await,
        "feed a1",
    );
    assert_eq!(items_a1.len(), 1);
    assert_eq!(feed_accepts.load(Ordering::Relaxed), 1);
    assert_eq!(downloader.pool_idle_count(), 1);

    let items_a2 = must(
        downloader
            .fetch_feed("http://feeds.example.org:8080/feed-a.xml")
            .await,
        "feed a2",
    );
    assert_eq!(items_a2.len(), 1);
    assert_eq!(feed_accepts.load(Ordering::Relaxed), 1);

    // Distinct feed B on exact same host MUST dial a separate connection (zero cross-feed pooling).
    let items_b = must(
        downloader
            .fetch_feed("http://feeds.example.org:8080/feed-b.xml")
            .await,
        "feed b",
    );
    assert_eq!(items_b.len(), 1);
    assert_eq!(feed_accepts.load(Ordering::Relaxed), 2);
    assert_eq!(downloader.pool_idle_count(), 2);

    // Polling executes `.torrent` download with `Connection: close` (unpooled, fresh connection).
    let rep = downloader.poll_once(&session, &mgr).await;
    assert_eq!(rep.added_torrents.len(), 1);
    assert_eq!(feed_accepts.load(Ordering::Relaxed), 3);
    assert_eq!(torrent_conn_close_seen.load(Ordering::Relaxed), 1);
    assert_eq!(downloader.pool_idle_count(), 2);

    downloader.clear_pool();
    assert_eq!(downloader.pool_idle_count(), 0);

    srv_task.abort();
    session.shutdown().await;
}

#[tokio::test]
async fn m27_rss_poller_precompiles_rules_and_bounds_failed_guid_counts() {
    let harness = SimNetHarness::new(0x8550_4D27);
    let clock = SimClock::new();
    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 92, 0, 2));
    let feed_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 92));
    harness.add_interface("eth0", vec![client_ip]);
    harness.add_interface("rss_srv", vec![feed_ip]);
    harness.add_dns_record("m27.example.org", vec![feed_ip]);

    let rss_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "rss_srv",
        empty_tls(),
    );
    let mut listener = must(rss_tr.listen_tcp(8082).await, "listen");
    let srv_task = tokio::spawn(async move {
        let feed_xml = br#"<rss version="2.0"><channel>
<item><title>Debian 12.1 x64</title><guid>g-match-1</guid><link>http://m27.example.org:8082/ok.torrent</link></item>
<item><title>Debian 12.1 beta</title><guid>g-neg-2</guid><link>http://m27.example.org:8082/neg.torrent</link></item>
<item><title>Ubuntu 24.04 x64</title><guid>g-nomatch-3</guid><link>http://m27.example.org:8082/other.torrent</link></item>
</channel></rss>"#;
        let torrent_bytes = build_v1_torrent_bytes("m27.bin", 0x77, 16_384);
        while let Ok((mut stream, _)) = listener.accept().await {
            let t_bytes = torrent_bytes.clone();
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let path = req
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("");
                    let body: &[u8] = if path.contains("ok.torrent") {
                        &t_bytes
                    } else {
                        feed_xml
                    };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    write_all_stream(&mut *stream, hdr.as_bytes()).await;
                    write_all_stream(&mut *stream, body).await;
                    let _ = stream.flush().await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    let (session, _disk, _backend) = spawn_sim_session(
        &harness,
        &clock,
        "eth0",
        client_ip,
        &["/downloads"],
        &[],
        0x8550_4D28,
    )
    .await;
    let mgr = AutomationManager::new(Arc::new(SimDiskSpaceProbe::new(Some(100_000_000))));
    must(
        mgr.set_rss_config(
            vec![RssFeedConfig {
                url: "http://m27.example.org:8082/feed.xml".to_owned(),
                name: Some("M27".to_owned()),
                enabled: true,
                refresh_interval_secs: 60,
            }],
            vec![
                RssRule {
                    id: "match-disabled".to_owned(),
                    name: "DisabledRule".to_owned(),
                    enabled: false,
                    feed_urls: Vec::new(),
                    must_contain: "Debian".to_owned(),
                    must_not_contain: String::new(),
                    use_regex: true,
                    ignore_case: false,
                    episode_filter: None,
                    category: None,
                    tags: Default::default(),
                    save_path: Some("/downloads".to_owned()),
                    auto_tmm: false,
                    add_paused: true,
                },
                RssRule {
                    id: "debian-release".to_owned(),
                    name: "DebianRelease".to_owned(),
                    enabled: true,
                    feed_urls: Vec::new(),
                    must_contain: r"^Debian\s+\d+\.\d+".to_owned(),
                    must_not_contain: "beta".to_owned(),
                    use_regex: true,
                    ignore_case: true,
                    episode_filter: None,
                    category: None,
                    tags: Default::default(),
                    save_path: Some("/downloads".to_owned()),
                    auto_tmm: false,
                    add_paused: true,
                },
            ],
        ),
        "set rss",
    );

    let client_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        empty_tls(),
    ));
    let cfg = RssConfig {
        max_seen_guids: 3,
        ..RssConfig::default()
    };
    let mut downloader = RssAutoDownloader::new(client_tr, cfg);

    // Bounded failed_guid_counts: inserting 10 distinct failing GUIDs caps map length at max_seen_guids (3).
    for idx in 0..10 {
        let _ = downloader.record_failed_guid(format!("fail-{idx}"));
    }
    assert_eq!(downloader.failed_guid_len(), 3);
    assert_eq!(downloader.failure_count_for_guid("fail-0"), 0);
    assert_eq!(downloader.failure_count_for_guid("fail-9"), 1);

    let rep = downloader.poll_once(&session, &mgr).await;
    assert_eq!(rep.items_seen, 3);
    assert_eq!(rep.matched, 1, "only non-beta Debian item should match");
    assert_eq!(rep.added_torrents.len(), 1);

    srv_task.abort();
    session.shutdown().await;
}

fn build_v1_torrent_with_tracker(
    name: &str,
    seed_byte: u8,
    payload_len: usize,
    announce: &str,
) -> TorrentMetainfo {
    let data = vec![seed_byte; payload_len];
    let piece_len = 16_384_usize;
    let mut pieces = Vec::new();
    for ch in data.chunks(piece_len) {
        let digest: [u8; 20] = Sha1::digest(ch).into();
        pieces.extend_from_slice(&digest);
    }

    let mut info = BTreeMap::new();
    info.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(payload_len).unwrap_or(0)),
    );
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::try_from(piece_len).unwrap_or(16_384)),
    );
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));

    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        BencodeValue::Bytes(announce.as_bytes().to_vec()),
    );
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root));
    parse_v1(&raw)
}

#[tokio::test]
async fn m26_and_l8_queue_enforcement_slot_promotion_and_bulk_trackers() {
    let harness = SimNetHarness::new(0x0026_0008);
    let clock = SimClock::new();
    let if_name = "eth0";
    let bind_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 20));
    harness.add_interface(if_name, vec![bind_ip]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        if_name,
        empty_tls(),
    ));

    let seed1_bytes = vec![0x31_u8; 16_384];
    let seed2_bytes = vec![0x32_u8; 16_384];
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x26_0001);
    sim_disk.set_mounted("/dl", true);
    let _ = sim_disk.write_at("/dl", "seed1.bin", 0, &seed1_bytes);
    let _ = sim_disk.write_at("/dl", "seed2.bin", 0, &seed2_bytes);
    let _ = sim_disk.fsync_all("/dl");

    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::clone(&backend) as Arc<dyn bt_disk::StorageBackend>,
        Arc::clone(&clock_dyn),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 4,
            max_connections: 32,
            max_half_open: 16,
            ..SessionConfig::default()
        },
        empty_tls(),
    );
    opts.listen_port = 0;
    opts.enable_dht = false;
    opts.rng_seed = Some(0x26_0002);
    opts.queue_config = QueueConfig {
        max_active_downloads: 1,
        max_active_seeds: 1,
        max_active_checking: 1,
        slow_download_threshold_bps: 2_048,
        slow_upload_threshold_bps: 1_024,
        slow_grace_ms: 60_000,
        low_seed_priority_boost: false,
    };

    let session = must(
        SessionSupervisor::start(
            opts,
            clock_dyn,
            transport,
            Arc::clone(&disk) as Arc<dyn SwarmDisk>,
            state,
        )
        .await,
        "SessionSupervisor::start",
    );

    let meta_dl1 =
        build_v1_torrent_with_tracker("dl1.bin", 0x11, 16_384, "http://tr1.example.org/announce");
    let meta_dl2 =
        build_v1_torrent_with_tracker("dl2.bin", 0x22, 16_384, "http://tr2.example.org/announce");
    let meta_s1 =
        build_v1_torrent_with_tracker("seed1.bin", 0x31, 16_384, "http://tr3.example.org/announce");
    let meta_s2 =
        build_v1_torrent_with_tracker("seed2.bin", 0x32, 16_384, "http://tr4.example.org/announce");

    let dl1 = TorrentId(101);
    let dl2 = TorrentId(102);
    must(
        session
            .add_torrent(dl1, "/dl".to_owned(), meta_dl1, Vec::new(), None)
            .await,
        "add dl1",
    );
    must(
        session
            .add_torrent(dl2, "/dl".to_owned(), meta_dl2, Vec::new(), None)
            .await,
        "add dl2",
    );

    // 1. Download active-slot enforcement: max_active_downloads = 1 -> dl1 active, dl2 queue_paused.
    let sched0 = session.evaluate_queue_and_share_limits().await;
    assert_eq!(sched0.active_downloads.len(), 1);
    assert!(sched0.active_downloads.contains(&dl1));
    assert!(!sched0.active_downloads.contains(&dl2));

    let dl1_idx = session.lookup_by_id(dl1);
    let dl2_idx = session.lookup_by_id(dl2);
    assert!(dl1_idx.is_some_and(|e| e.inbound_accept_enabled));
    assert!(
        dl2_idx.is_some_and(|e| !e.inbound_accept_enabled),
        "queued torrent must block inbound peers while queue_paused"
    );
    let dl2_status = session.torrent_status(dl2).await;
    assert!(
        dl2_status.is_some_and(|s| !s.paused),
        "queue_paused must NOT overwrite user paused=false"
    );

    // 2. Slow-inactive grace (60s): dl1 becomes slow_inactive and yields slot, promoting dl2!
    clock.advance_ms(65_000);
    let sched1 = session.evaluate_queue_and_share_limits().await;
    assert!(sched1.slow_inactive.contains(&dl1));
    assert!(
        sched1.active_downloads.contains(&dl2),
        "dl2 must be promoted when dl1 enters slow_inactive"
    );
    assert!(
        session
            .lookup_by_id(dl2)
            .is_some_and(|e| e.inbound_accept_enabled),
        "promoted torrent dl2 must re-enable inbound accept"
    );

    // 3. Seed active-slot cap (max_active_seeds = 1): recheck seed1 & seed2 to finish, then evaluate.
    let s1 = TorrentId(103);
    let s2 = TorrentId(104);
    must(
        session
            .add_torrent(s1, "/dl".to_owned(), meta_s1, Vec::new(), None)
            .await,
        "add s1",
    );
    must(
        session
            .add_torrent(s2, "/dl".to_owned(), meta_s2, Vec::new(), None)
            .await,
        "add s2",
    );
    let _ = session.recheck_torrent(s1).await;
    let _ = session.recheck_torrent(s2).await;
    for _ in 0..50 {
        let st1 = session.torrent_status(s1).await;
        let st2 = session.torrent_status(s2).await;
        if st1.is_some_and(|s| s.is_finished) && st2.is_some_and(|s| s.is_finished) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let sched_seed = session.evaluate_queue_and_share_limits().await;
    assert_eq!(sched_seed.active_seeds.len(), 1);
    assert!(
        (sched_seed.active_seeds.contains(&s1) ^ sched_seed.active_seeds.contains(&s2)),
        "exactly one seed may hold the 1 active seed slot"
    );
    let (active_seed, queued_seed) = if sched_seed.active_seeds.contains(&s1) {
        (s1, s2)
    } else {
        (s2, s1)
    };
    assert!(
        session
            .lookup_by_id(active_seed)
            .is_some_and(|e| e.inbound_accept_enabled)
    );
    assert!(
        session
            .lookup_by_id(queued_seed)
            .is_some_and(|e| !e.inbound_accept_enabled)
    );

    // Pausing active_seed promotes queued_seed on next queue evaluation.
    must(
        session.pause_torrent(active_seed).await,
        "pause active seed",
    );
    let sched_after_pause = session.evaluate_queue_and_share_limits().await;
    assert!(sched_after_pause.active_seeds.contains(&queued_seed));
    assert!(
        session
            .lookup_by_id(queued_seed)
            .is_some_and(|e| e.inbound_accept_enabled)
    );

    // 4. L8 bulk tracker collection matches per-torrent tracker queries across shards.
    let all_trackers = session.list_all_torrent_trackers().await;
    assert_eq!(all_trackers.len(), 4);
    for (tid, expected_host) in [
        (dl1, "tr1.example.org"),
        (dl2, "tr2.example.org"),
        (s1, "tr3.example.org"),
        (s2, "tr4.example.org"),
    ] {
        let single = session.torrent_trackers(tid).await;
        let bulk = all_trackers.get(&tid);
        assert!(bulk.is_some(), "missing torrent {tid:?} in bulk trackers");
        assert_eq!(
            bulk.map(|v| v.iter().map(|t| t.url.clone()).collect::<Vec<_>>()),
            single.map(|v| v.iter().map(|t| t.url.clone()).collect::<Vec<_>>())
        );
        assert!(
            bulk.is_some_and(|v| v.iter().any(|t| t.url.contains(expected_host))),
            "expected {expected_host} in bulk trackers for {tid:?}"
        );
    }

    session.shutdown().await;
}
