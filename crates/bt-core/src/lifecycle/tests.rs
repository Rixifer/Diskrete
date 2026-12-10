use super::*;
use crate::automation::{OsDiskSpaceProbe, SimDiskSpaceProbe};
use crate::{SessionConfig, SessionOptions, SessionSupervisor};
use bt_bencode::BencodeValue;
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend, StorageBackend};
use bt_metainfo::{InfoHashSet, InfoHashV1, PeerId, TorrentMetainfo, parse_torrent};
use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig};
use bt_state::{EphemeralStateStore, StateStore};
use bt_wire::MsePolicy;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
    links: Vec<PathBuf>,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("diskrete_lc_{label}_{}_{seq}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap_or_else(|e| panic!("mkdir temp: {e}"));
        Self {
            path,
            links: Vec::new(),
        }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        for link in self.links.iter().rev() {
            #[cfg(windows)]
            let _ = std::fs::remove_dir(link);
            #[cfg(not(windows))]
            let _ = std::fs::remove_file(link);
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn create_dir_link(link: &Path, target: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap_or_else(|e| panic!("symlink: {e}"));
    #[cfg(windows)]
    {
        let st = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap_or_else(|e| panic!("spawn mklink: {e}"));
        assert!(st.success(), "mklink /J failed: {st:?}");
    }
}

fn snap(id: u64, save_path: &str, paused: bool, is_seeding: bool) -> TorrentStatusSnapshot {
    TorrentStatusSnapshot {
        id: TorrentId(id),
        generation: 1,
        info_hashes: InfoHashSet::V1(InfoHashV1([u8::try_from(id).unwrap_or(1); 20])),
        local_peer_id: PeerId([0_u8; 20]),
        name: format!("t-{id}"),
        save_path: save_path.to_owned(),
        is_private: false,
        paused,
        metadata_known: true,
        is_finished: is_seeding,
        is_seeding,
        num_pieces: 1,
        num_have: u32::from(is_seeding),
        num_flushed: u32::from(is_seeding),
        total_size: 16_384,
        left_bytes: if is_seeding { 0 } else { 16_384 },
        download_rate_bps: 0,
        upload_rate_bps: 0,
        eta_secs: None,
        uploaded_delta: 0,
        downloaded_delta: 0,
        connected_peers: 0,
        known_peers: 0,
        banned_peers: 0,
        encrypted_peers: 0,
        mse_fallback_peers: 0,
        blocked_internal_peers: 0,
        awaiting_file_selection: false,
        quarantine_reason: None,
        paused_for_exit_change: false,
        warnings: Vec::new(),
        seed_memory_shed: false,
        has_unregistered_tracker: false,
        primary_tracker_domain: None,
    }
}

fn sample_metainfo(name: &str) -> TorrentMetainfo {
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), BencodeValue::Int(16_384));
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xAA_u8; 20]));
    let mut root = BTreeMap::new();
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    parse_torrent(&bt_bencode::encode_value(&BencodeValue::Dict(root)))
        .unwrap_or_else(|e| panic!("parse: {e}"))
}

#[test]
fn config_validation_rejects_bad_hysteresis_and_tags() {
    let missing_min = LifecycleConfig {
        enabled: true,
        resume_free_bytes: Some(100),
        ..Default::default()
    };
    assert!(matches!(
        missing_min.validate_and_normalize(),
        Err(LifecycleError::InvalidConfig(_))
    ));

    let inverted = LifecycleConfig {
        enabled: true,
        min_free_bytes: Some(500),
        resume_free_bytes: Some(400),
        ..Default::default()
    };
    assert!(matches!(
        inverted.validate_and_normalize(),
        Err(LifecycleError::InvalidConfig(_))
    ));

    let comma_tag = LifecycleConfig {
        enabled: true,
        unregistered_tag: Some("bad,tag".to_owned()),
        ..Default::default()
    };
    assert!(matches!(
        comma_tag.validate_and_normalize(),
        Err(LifecycleError::InvalidTag(_))
    ));

    let bidi_tag = LifecycleConfig {
        enabled: true,
        unregistered_tag: Some("bad\u{202E}tag".to_owned()),
        ..Default::default()
    };
    assert!(matches!(
        bidi_tag.validate_and_normalize(),
        Err(LifecycleError::InvalidTag(_))
    ));

    let blank = LifecycleConfig {
        enabled: true,
        unregistered_tag: Some("   ".to_owned()),
        ..Default::default()
    }
    .validate_and_normalize()
    .unwrap_or_else(|e| panic!("blank tag normalize: {e}"));
    assert_eq!(blank.unregistered_tag, None);

    let ok = LifecycleConfig {
        enabled: true,
        min_free_bytes: Some(500),
        resume_free_bytes: Some(1_000),
        unregistered_tag: Some("  unregistered  ".to_owned()),
        unregistered_grace_secs: 60,
    }
    .validate_and_normalize()
    .unwrap_or_else(|e| panic!("valid config: {e}"));
    assert_eq!(ok.unregistered_tag.as_deref(), Some("unregistered"));
}

#[test]
fn low_space_watermark_hysteresis_and_manual_pause_preservation() {
    let clock = SimClock::new();
    let probe = SimDiskSpaceProbe::new(None);
    probe.set_available_bytes("/pool", 900);
    let auto = AutomationManager::new(Arc::new(OsDiskSpaceProbe));

    let mut disabled = LifecycleEngine::new(LifecycleConfig {
        enabled: false,
        min_free_bytes: Some(1_000),
        resume_free_bytes: Some(1_500),
        ..Default::default()
    })
    .unwrap_or_else(|e| panic!("disabled eng: {e}"));
    assert!(
        disabled
            .evaluate_snapshots(&[snap(1, "/pool/a", false, false)], &auto, &probe, 0)
            .paused_for_low_space
            .is_empty()
    );

    let mut eng = LifecycleEngine::new(LifecycleConfig {
        enabled: true,
        min_free_bytes: Some(1_000),
        resume_free_bytes: Some(1_500),
        ..Default::default()
    })
    .unwrap_or_else(|e| panic!("eng: {e}"));

    let r1 = eng.evaluate_snapshots(
        &[
            snap(1, "/pool/a", false, false),
            snap(2, "/pool/b", false, true),
            snap(3, "/pool/c", true, false),
            snap(4, "/missing/d", false, false),
        ],
        &auto,
        &probe,
        clock.now_ms(),
    );
    assert_eq!(
        r1.paused_for_low_space.first().map(|p| p.torrent_id),
        Some(1)
    );
    assert_eq!(r1.paused_for_low_space.len(), 1);
    assert_eq!(r1.probe_errors.len(), 1);

    clock.advance_ms(5_000);
    probe.set_available_bytes("/pool", 1_200);
    let paused = [
        snap(1, "/pool/a", true, false),
        snap(3, "/pool/c", true, false),
    ];
    let r2 = eng.evaluate_snapshots(&paused, &auto, &probe, clock.now_ms());
    assert!(r2.resumed_from_low_space.is_empty());

    clock.advance_ms(5_000);
    probe.set_available_bytes("/pool", 1_600);
    let r3 = eng.evaluate_snapshots(&paused, &auto, &probe, clock.now_ms());
    assert_eq!(r3.resumed_from_low_space, vec![1]);
    assert!(eng.paused_for_low_space().is_empty());

    // Without resume_free_bytes, paused torrents stay paused even after space recovers.
    eng.set_config(LifecycleConfig {
        enabled: true,
        min_free_bytes: Some(1_000),
        resume_free_bytes: None,
        ..Default::default()
    })
    .unwrap_or_else(|e| panic!("set_config: {e}"));
    probe.set_available_bytes("/pool", 500);
    let _ = eng.evaluate_snapshots(
        &[snap(5, "/pool/e", false, false)],
        &auto,
        &probe,
        clock.now_ms(),
    );
    probe.set_available_bytes("/pool", 5_000);
    let r4 = eng.evaluate_snapshots(
        &[snap(5, "/pool/e", true, false)],
        &auto,
        &probe,
        clock.now_ms(),
    );
    assert!(r4.resumed_from_low_space.is_empty());
    assert!(eng.paused_for_low_space().contains_key(&TorrentId(5)));
}

#[test]
fn unregistered_tracker_grace_window_tags_and_recovers_without_deleting() {
    let clock = SimClock::new();
    let probe = SimDiskSpaceProbe::new(Some(10_000));
    let auto = AutomationManager::new(Arc::new(OsDiskSpaceProbe));
    let mut eng = LifecycleEngine::new(LifecycleConfig {
        enabled: true,
        unregistered_tag: Some("unregistered".to_owned()),
        unregistered_grace_secs: 60,
        ..Default::default()
    })
    .unwrap_or_else(|e| panic!("eng: {e}"));

    let mut t = snap(7, "/dl", false, true);
    t.has_unregistered_tracker = true;
    assert!(
        eng.evaluate_snapshots(std::slice::from_ref(&t), &auto, &probe, clock.now_ms())
            .tagged_unregistered
            .is_empty()
    );
    clock.advance_ms(30_000);
    assert!(
        eng.evaluate_snapshots(std::slice::from_ref(&t), &auto, &probe, clock.now_ms())
            .tagged_unregistered
            .is_empty()
    );

    // Transient recovery resets the grace window.
    t.has_unregistered_tracker = false;
    clock.advance_ms(1_000);
    assert!(
        eng.evaluate_snapshots(std::slice::from_ref(&t), &auto, &probe, clock.now_ms())
            .untagged_recovered
            .is_empty()
    );

    t.has_unregistered_tracker = true;
    clock.advance_ms(1_000);
    assert!(
        eng.evaluate_snapshots(std::slice::from_ref(&t), &auto, &probe, clock.now_ms())
            .tagged_unregistered
            .is_empty()
    );
    clock.advance_ms(59_000);
    assert!(
        eng.evaluate_snapshots(std::slice::from_ref(&t), &auto, &probe, clock.now_ms())
            .tagged_unregistered
            .is_empty()
    );
    clock.advance_ms(1_000);
    let r2 = eng.evaluate_snapshots(std::slice::from_ref(&t), &auto, &probe, clock.now_ms());
    assert_eq!(r2.tagged_unregistered, vec![(7, "unregistered".to_owned())]);
    assert!(
        auto.torrent_metadata(TorrentId(7))
            .is_some_and(|m| m.tags.contains("unregistered"))
    );

    // Repeated tick is idempotent.
    assert!(
        eng.evaluate_snapshots(std::slice::from_ref(&t), &auto, &probe, clock.now_ms())
            .tagged_unregistered
            .is_empty()
    );

    t.has_unregistered_tracker = false;
    clock.advance_ms(1_000);
    let r3 = eng.evaluate_snapshots(&[t], &auto, &probe, clock.now_ms());
    assert_eq!(r3.untagged_recovered, vec![(7, "unregistered".to_owned())]);
    assert!(
        auto.torrent_metadata(TorrentId(7))
            .is_some_and(|m| !m.tags.contains("unregistered"))
    );
    assert!(eng.tagged_unregistered().is_empty());
}

#[test]
fn orphan_scan_respects_ownership_caps_and_refuses_escaping_symlinks() {
    let mut tmp = TempDirGuard::new("scan");
    let (root, outside) = (tmp.path.join("root"), tmp.path.join("outside"));
    let staging = root.join("staging");
    std::fs::create_dir_all(staging.join("sub")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir out: {e}"));
    std::fs::write(root.join("owned.bin"), b"12345").unwrap_or_else(|e| panic!("w: {e}"));
    std::fs::write(root.join(".bt_000000000000002a.parts"), b"part")
        .unwrap_or_else(|e| panic!("w: {e}"));
    std::fs::write(staging.join("sub/final_owned.bin"), b"abc")
        .unwrap_or_else(|e| panic!("w: {e}"));
    std::fs::write(root.join("orphan_a.bin"), b"orphan1").unwrap_or_else(|e| panic!("w: {e}"));
    std::fs::write(staging.join("orphan_b.bin"), b"orphan22").unwrap_or_else(|e| panic!("w: {e}"));
    std::fs::write(outside.join("secret.txt"), b"outside").unwrap_or_else(|e| panic!("w: {e}"));

    let link = root.join("escape_dir");
    create_dir_link(&link, &outside);
    tmp.links.push(link.clone());

    let idx = FileOwnershipIndex::from_records(&[TorrentFileOwnershipRecord {
        torrent_id: TorrentId(42),
        name: "sample".to_owned(),
        save_path: root.to_string_lossy().into_owned(),
        final_save_path: Some(staging.to_string_lossy().into_owned()),
        rel_paths: vec!["owned.bin".to_owned(), "sub/final_owned.bin".to_owned()],
    }]);
    assert!(idx.is_owned(&root.join("owned.bin")));
    assert!(idx.is_owned(&root.join(".bt_000000000000002a.parts")));
    assert!(idx.is_owned(&staging.join("sub/final_owned.bin")));

    assert_eq!(
        scan_orphans(&[], None, &idx, OrphanScanLimits::default()).err(),
        Some(LifecycleError::NoApprovedRoots)
    );
    assert!(matches!(
        scan_orphans(&[], Some(&link), &idx, OrphanScanLimits::default()),
        Err(LifecycleError::SymlinkEscape { .. })
    ));

    let rep = scan_orphans(
        std::slice::from_ref(&root),
        Some(&staging),
        &idx,
        OrphanScanLimits::default(),
    )
    .unwrap_or_else(|e| panic!("scan: {e}"));
    assert_eq!(
        (rep.skipped_symlinks, rep.entries.len(), rep.total_bytes),
        (1, 2, 15)
    );
    assert_eq!(
        rep.entries.first().map(|e| e.rel_path.as_str()),
        Some("orphan_a.bin")
    );
    assert_eq!(
        rep.entries.get(1).map(|e| e.rel_path.as_str()),
        Some("staging/orphan_b.bin")
    );
    assert!(
        !rep.entries
            .iter()
            .any(|e| e.rel_path.contains("secret.txt"))
    );
    assert_eq!(
        rep.confirmation_token,
        compute_confirmation_token(&rep.entries, rep.truncated)
    );

    let capped_depth = scan_orphans(
        std::slice::from_ref(&root),
        None,
        &idx,
        OrphanScanLimits {
            max_depth: 1,
            max_entries: 100,
        },
    )
    .unwrap_or_else(|e| panic!("depth cap: {e}"));
    assert!(capped_depth.truncated);

    let capped_entries = scan_orphans(
        &[root],
        None,
        &idx,
        OrphanScanLimits {
            max_depth: 16,
            max_entries: 2,
        },
    )
    .unwrap_or_else(|e| panic!("entry cap: {e}"));
    assert!(capped_entries.truncated);
}

#[test]
fn orphan_sweep_enforces_confirmation_token_quarantine_and_delete() {
    let mut tmp = TempDirGuard::new("sweep");
    let (root, outside) = (tmp.path.join("root"), tmp.path.join("outside"));
    std::fs::create_dir_all(root.join("nested")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir out: {e}"));
    let (f1, f2) = (root.join("nested/stale.bin"), root.join("extra.bin"));
    std::fs::write(&f1, b"hello").unwrap_or_else(|e| panic!("w: {e}"));
    std::fs::write(&f2, b"world!").unwrap_or_else(|e| panic!("w: {e}"));

    let empty_idx = FileOwnershipIndex::default();
    let s1 = scan_orphans(
        std::slice::from_ref(&root),
        None,
        &empty_idx,
        OrphanScanLimits::default(),
    )
    .unwrap_or_else(|e| panic!("s1: {e}"));

    assert_eq!(
        sweep_orphans(
            std::slice::from_ref(&root),
            None,
            &empty_idx,
            OrphanScanLimits::default(),
            OrphanSweepMode::MoveToQuarantine,
            " ",
        )
        .err(),
        Some(LifecycleError::MissingConfirmationToken)
    );
    assert_eq!(
        sweep_orphans(
            std::slice::from_ref(&root),
            None,
            &empty_idx,
            OrphanScanLimits::default(),
            OrphanSweepMode::MoveToQuarantine,
            "deadbeef",
        )
        .err(),
        Some(LifecycleError::ConfirmationTokenMismatch)
    );

    // Stale token after ownership changes must be rejected without touching files.
    let claimed_idx = FileOwnershipIndex::from_records(&[TorrentFileOwnershipRecord {
        torrent_id: TorrentId(9),
        name: "claimed".to_owned(),
        save_path: root.to_string_lossy().into_owned(),
        final_save_path: None,
        rel_paths: vec!["extra.bin".to_owned()],
    }]);
    assert_eq!(
        sweep_orphans(
            std::slice::from_ref(&root),
            None,
            &claimed_idx,
            OrphanScanLimits::default(),
            OrphanSweepMode::Delete,
            &s1.confirmation_token,
        )
        .err(),
        Some(LifecycleError::ConfirmationTokenMismatch)
    );
    assert!(f1.exists() && f2.exists());

    // Symlink/junction planted at `.diskrete-quarantine` must fail closed before moving anything.
    let q_link = root.join(DEFAULT_QUARANTINE_DIR_NAME);
    create_dir_link(&q_link, &outside);
    tmp.links.push(q_link.clone());
    assert!(matches!(
        sweep_orphans(
            std::slice::from_ref(&root),
            None,
            &empty_idx,
            OrphanScanLimits::default(),
            OrphanSweepMode::MoveToQuarantine,
            &s1.confirmation_token,
        ),
        Err(LifecycleError::SymlinkEscape { .. })
    ));
    #[cfg(windows)]
    let _ = std::fs::remove_dir(&q_link);
    #[cfg(not(windows))]
    let _ = std::fs::remove_file(&q_link);
    tmp.links.pop();

    let q = sweep_orphans(
        std::slice::from_ref(&root),
        None,
        &empty_idx,
        OrphanScanLimits::default(),
        OrphanSweepMode::MoveToQuarantine,
        &s1.confirmation_token,
    )
    .unwrap_or_else(|e| panic!("quarantine: {e}"));
    assert_eq!((q.swept_count, q.reclaimed_bytes), (2, 11));
    assert!(!f1.exists() && !f2.exists());
    assert!(q.quarantined_paths.iter().all(|p| Path::new(p).exists()));

    let rescan = scan_orphans(
        std::slice::from_ref(&root),
        None,
        &empty_idx,
        OrphanScanLimits::default(),
    )
    .unwrap_or_else(|e| panic!("rescan: {e}"));
    assert!(rescan.entries.is_empty());

    let f3 = root.join("delete_me.bin");
    std::fs::write(&f3, b"bye").unwrap_or_else(|e| panic!("w: {e}"));
    let s2 = scan_orphans(
        std::slice::from_ref(&root),
        None,
        &empty_idx,
        OrphanScanLimits::default(),
    )
    .unwrap_or_else(|e| panic!("s2: {e}"));
    let del = sweep_orphans(
        &[root],
        None,
        &empty_idx,
        OrphanScanLimits::default(),
        OrphanSweepMode::Delete,
        &s2.confirmation_token,
    )
    .unwrap_or_else(|e| panic!("del: {e}"));
    assert_eq!((del.swept_count, del.reclaimed_bytes), (1, 3));
    assert!(!f3.exists());
}

#[tokio::test]
async fn session_supervisor_collects_ownership_and_evaluates_lifecycle() {
    let tmp = TempDirGuard::new("session");
    let (staging, final_dir) = (tmp.path.join("staging"), tmp.path.join("final"));
    std::fs::create_dir_all(&staging).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::create_dir_all(&final_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let harness = SimNetHarness::new(0x4E01);
    harness.add_interface("eth0", vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);
    let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("tls: {e}"));
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        tls.clone(),
    ));
    let sim_clock = Arc::new(SimClock::new());
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&sim_clock) as Arc<dyn Clock>;
    let backend = Arc::new(SimStorageBackend::new(SimDisk::new(
        SimDiskConfig::default(),
        41,
    )));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig::default(),
        backend as Arc<dyn StorageBackend>,
        Arc::clone(&clock_dyn),
    ));
    let state: Arc<dyn StateStore> = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 1,
            mse_policy: MsePolicy::Disabled,
            ..SessionConfig::default()
        },
        tls,
    );
    (opts.enable_dht, opts.enable_dht_socket) = (false, false);
    let handle = SessionSupervisor::start(opts, clock_dyn, transport, disk, state)
        .await
        .unwrap_or_else(|e| panic!("start: {e}"));

    let mut cfg = handle.default_swarm_config();
    cfg.initial_final_save_path = Some(final_dir.to_string_lossy().into_owned());
    handle
        .add_torrent(
            TorrentId(11),
            staging.to_string_lossy().into_owned(),
            sample_metainfo("movie.mkv"),
            Vec::new(),
            Some(cfg),
        )
        .await
        .unwrap_or_else(|e| panic!("add: {e}"));

    let idx = handle.build_file_ownership_index().await;
    assert!(idx.is_owned(&staging.join("movie.mkv")));
    assert!(idx.is_owned(&final_dir.join("movie.mkv")));

    let probe = SimDiskSpaceProbe::new(Some(500));
    let auto = AutomationManager::new(Arc::new(OsDiskSpaceProbe));
    let mut eng = LifecycleEngine::new(LifecycleConfig {
        enabled: true,
        min_free_bytes: Some(1_000),
        resume_free_bytes: Some(1_500),
        ..Default::default()
    })
    .unwrap_or_else(|e| panic!("eng: {e}"));

    let r1 = handle.evaluate_lifecycle(&mut eng, &auto, &probe).await;
    assert_eq!(r1.paused_for_low_space.len(), 1);
    assert!(
        handle
            .torrent_status(TorrentId(11))
            .await
            .is_some_and(|s| s.paused)
    );

    sim_clock.advance_ms(5_000);
    probe.set_available_bytes(&staging, 2_000);
    let r2 = handle.evaluate_lifecycle(&mut eng, &auto, &probe).await;
    assert_eq!(r2.resumed_from_low_space, vec![11]);
    assert!(
        handle
            .torrent_status(TorrentId(11))
            .await
            .is_some_and(|s| !s.paused)
    );
    handle.shutdown().await;
}
