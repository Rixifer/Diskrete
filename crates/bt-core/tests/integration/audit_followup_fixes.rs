//! Mythos audit follow-up regression suite (`bt-core`):
//! - `#1`: Watch-folder and RSS adds honor `staging_dir` via `resolve_staging_add_plan`.
//! - `#2`: `TorrentExtrasRecord` build/restore round-trip + shard `torrent_extras:{id}` persistence.
//! - `#3`: `SessionHandle::is_vpn_nat_pmp_enabled` and `SessionHandle::state` helpers.
//! - `#4`: Incremental per-file MOTW candidate detection (`completed_risky_files_for_piece`).
//! - `#5`: Plain `resume_torrent` rejects while `awaiting_file_selection == true`.
//! - `#10`: `update_external_port` propagates updated port to tracker `listen_endpoints`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bt_bencode::BencodeValue;
use bt_core::automation::resolve_staging_add_plan;
use bt_core::{
    AutomationManager, CoreError, NetworkSettingsSnapshot, SessionConfig, SessionHandle,
    SessionOptions, SessionSupervisor, SimDiskSpaceProbe, SwarmIdentity, SwarmInitConfig,
    TorrentExtrasRecord, TorrentSwarm, WatchFolderOutcomeKind, WatchFolderRule, WatchFolderScanner,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend, StorageBackend};
use bt_metainfo::{
    MetainfoError, PeerId, TorrentId, TorrentMetainfo, parse_info_bytes, parse_magnet_uri,
    parse_torrent,
};
use bt_net::{AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{BoxFuture, Clock, SimClock, SimDisk, SimDiskConfig, SimRng, VirtualStorage as _};
use bt_state::{EphemeralStateStore, StateStore, TorrentResumeRecord, sanitize_resume_save_path};
use bt_tracker::{AnnounceRequest, AnnounceResponse, ListenEndpoint, TrackerBackend, TrackerError};
use bt_wire::{IpBlocklist, MsePolicy};
use sha1::{Digest as _, Sha1};

const PIECE_LEN: u32 = 16 * 1024;

fn empty_tls() -> StrictTlsConfig {
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    tls
}

fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0_u8; len];
    SimRng::fill_pattern_at(seed, 0, &mut buf);
    buf
}

fn build_multi_file_torrent(
    files: &[(&str, usize)],
    tracker_url: Option<&str>,
) -> (Vec<u8>, TorrentMetainfo) {
    let mut stream = Vec::new();
    let mut file_dicts = Vec::new();
    for (idx, &(name, len)) in files.iter().enumerate() {
        let data = prng_bytes(
            0xA000_u64.saturating_add(u64::try_from(idx).unwrap_or(0)),
            len,
        );
        stream.extend_from_slice(&data);
        let mut f_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        f_map.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(len).unwrap_or(0)),
        );
        f_map.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![BencodeValue::Bytes(name.as_bytes().to_vec())]),
        );
        file_dicts.push(BencodeValue::Dict(f_map));
    }

    let mut pieces = Vec::new();
    for chunk in stream.chunks(usize::try_from(PIECE_LEN).unwrap_or(16_384)) {
        let digest: [u8; 20] = Sha1::digest(chunk).into();
        pieces.extend_from_slice(&digest);
    }

    let mut info: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    info.insert(b"files".to_vec(), BencodeValue::List(file_dicts));
    info.insert(b"name".to_vec(), BencodeValue::Bytes(b"audit-pkg".to_vec()));
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(PIECE_LEN)),
    );
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));

    let mut root: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    if let Some(url) = tracker_url {
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(url.as_bytes().to_vec()),
        );
    }
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));

    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root));
    let meta = parse_torrent(&raw).unwrap_or_else(|e| panic!("parse_torrent: {e}"));
    (raw, meta)
}

async fn start_test_session(
    harness: &SimNetHarness,
    clock: &SimClock,
    policy: CompartmentPolicy,
    if_name: &str,
    bind_ip: Ipv4Addr,
    vpn_nat_pmp_enabled: bool,
    save_root: &str,
) -> SessionHandle {
    harness.add_interface(if_name, vec![IpAddr::V4(bind_ip)]);
    let transport = Arc::new(harness.transport(policy, if_name, empty_tls()));
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x5150_9911);
    sim_disk.set_mounted(save_root, true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig::default(),
        backend as Arc<dyn StorageBackend>,
        Arc::clone(&clock_dyn),
    ));
    let state: Arc<dyn StateStore> = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 2,
            mse_policy: MsePolicy::Disabled,
            ..SessionConfig::default()
        },
        empty_tls(),
    );
    opts.listen_port = 6881;
    opts.vpn_nat_pmp_enabled = vpn_nat_pmp_enabled;
    opts.enable_dht = false;
    opts.enable_dht_socket = false;
    opts.rng_seed = Some(0xCAFE_BEEF);

    SessionSupervisor::start(opts, clock_dyn, transport, disk, state)
        .await
        .unwrap_or_else(|e| panic!("SessionSupervisor::start: {e}"))
}

#[tokio::test]
async fn staging_plan_and_watch_folder_honor_staging_dir() {
    let harness = SimNetHarness::new(0x1111_2222);
    let clock = harness.clock();
    let session = start_test_session(
        &harness,
        &clock,
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        Ipv4Addr::new(10, 44, 0, 2),
        false,
        "/library",
    )
    .await;

    let tmp = std::env::temp_dir().join(format!(
        "bt_core_audit_watch_{}_{}",
        std::process::id(),
        clock.now_ms()
    ));
    let _ = std::fs::create_dir_all(&tmp);
    let staging_dir = tmp.join("staging");
    let final_dir = tmp.join("library");
    let watch_dir = tmp.join("watch");
    let _ = std::fs::create_dir_all(&staging_dir);
    let _ = std::fs::create_dir_all(&final_dir);
    let _ = std::fs::create_dir_all(&watch_dir);

    let staging_str = sanitize_resume_save_path(&staging_dir.to_string_lossy())
        .unwrap_or_else(|e| panic!("sanitize staging: {e}"));
    let final_str = sanitize_resume_save_path(&final_dir.to_string_lossy())
        .unwrap_or_else(|e| panic!("sanitize final: {e}"));

    let automation = AutomationManager::new(Arc::new(SimDiskSpaceProbe::new(Some(1_000_000_000))));
    // Unset staging_dir -> returns final_save, None.
    let (init_path, cfg_opt) = resolve_staging_add_plan(&session, &automation, &final_str);
    assert_eq!(init_path, final_str);
    assert!(cfg_opt.is_none());

    // Configure staging_dir -> resolves to staging_dir + initial_final_save_path.
    automation.update_network_settings(NetworkSettingsSnapshot {
        staging_dir: Some(staging_str.clone()),
        ..NetworkSettingsSnapshot::default()
    });
    let (staged_path, cfg_opt) = resolve_staging_add_plan(&session, &automation, &final_str);
    assert_eq!(staged_path, staging_str);
    let cfg = cfg_opt.unwrap_or_else(|| panic!("expected SwarmInitConfig override"));
    assert_eq!(
        cfg.initial_final_save_path.as_deref(),
        Some(final_str.as_str())
    );

    // Same path as final_save -> no staging override.
    let (same_path, same_cfg) = resolve_staging_add_plan(&session, &automation, &staging_str);
    assert_eq!(same_path, staging_str);
    assert!(same_cfg.is_none());

    // End-to-end watch-folder .torrent add honors staging_dir.
    let (raw_torrent, meta) = build_multi_file_torrent(&[("clip.mkv", 20_000)], None);
    let torrent_file = watch_dir.join("sample.torrent");
    std::fs::write(&torrent_file, &raw_torrent)
        .unwrap_or_else(|e| panic!("write watch torrent: {e}"));
    automation
        .set_watch_rules(vec![WatchFolderRule {
            dir: watch_dir.clone(),
            default_save_path: final_str.clone(),
            category: None,
            tags: BTreeSet::new(),
            paused: true,
            delete_after_add: false,
            processed_suffix: ".added".to_owned(),
            sequential: false,
        }])
        .unwrap_or_else(|e| panic!("set_watch_rules: {e}"));
    let report = WatchFolderScanner::scan_once(&session, &automation).await;
    assert_eq!(report.outcomes.len(), 1);
    let item = report
        .outcomes
        .first()
        .unwrap_or_else(|| panic!("missing watch item"));
    assert_eq!(item.kind, WatchFolderOutcomeKind::Added);
    let tid = TorrentId(item.torrent_id.unwrap_or(0));
    let snap = session
        .torrent_status(tid)
        .await
        .unwrap_or_else(|| panic!("torrent status missing"));
    assert_eq!(snap.save_path, staging_str);

    // Confirm persisted extras captured final_save_path!
    tokio::time::sleep(Duration::from_millis(50)).await;
    let raw_extras = session
        .state()
        .load_meta(&format!("torrent_extras:{}", tid.0))
        .await
        .unwrap_or_else(|e| panic!("load_meta: {e}"))
        .unwrap_or_else(|| panic!("torrent_extras missing"));
    let extras: TorrentExtrasRecord =
        serde_json::from_slice(&raw_extras).unwrap_or_else(|e| panic!("decode extras: {e}"));
    assert_eq!(extras.final_save_path.as_deref(), Some(final_str.as_str()));
    assert!(
        extras.raw_info_bytes.is_none(),
        "raw_info_bytes should live in binary torrent_info:{{id}}, not extras JSON"
    );
    let raw_info = session
        .state()
        .load_meta(&format!("torrent_info:{}", tid.0))
        .await
        .unwrap_or_else(|e| panic!("load_meta info: {e}"))
        .unwrap_or_else(|| panic!("torrent_info missing"));
    assert_eq!(raw_info, meta.raw_info_bytes);

    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn extras_roundtrip_persists_and_deletes_on_remove() {
    let (_raw, meta) =
        build_multi_file_torrent(&[("movie.mkv", 20_000), ("bonus.exe", 4_000)], None);
    let tid = TorrentId(77);
    let mut cfg = SwarmInitConfig {
        pause_on_metadata: true,
        initial_final_save_path: Some("/library".to_owned()),
        initial_quarantine_reason: Some("unsafe extension".to_owned()),
        initial_awaiting_file_selection: true,
        initial_file_priorities: Some(vec![4, 0]),
        ..SwarmInitConfig::default()
    };
    let (swarm, _effects) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: tid,
            generation: 1,
            local_peer_id: PeerId([9_u8; 20]),
            save_path: "/staging".to_owned(),
        },
        meta.clone(),
        None,
        Vec::new(),
        cfg.clone(),
        &IpBlocklist::default(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("from_metainfo: {e}"));

    assert!(swarm.paused);
    assert!(swarm.awaiting_file_selection);
    assert_eq!(swarm.quarantine_reason.as_deref(), Some("unsafe extension"));
    assert_eq!(swarm.final_save_path.as_deref(), Some("/library"));

    let built_extras = swarm.build_extras_record();
    assert_eq!(built_extras.file_priorities, vec![4, 0]);
    assert_eq!(built_extras.final_save_path.as_deref(), Some("/library"));
    assert_eq!(
        built_extras.quarantine_reason.as_deref(),
        Some("unsafe extension")
    );
    assert!(built_extras.awaiting_file_selection);
    assert!(built_extras.pause_on_metadata);
    assert_eq!(
        built_extras.raw_info_bytes.as_deref(),
        Some(meta.raw_info_bytes.as_slice())
    );

    // JSON round-trip and restore into a fresh swarm from raw_info_bytes.
    let encoded = serde_json::to_vec(&built_extras).unwrap_or_else(|e| panic!("encode: {e}"));
    let decoded: TorrentExtrasRecord =
        serde_json::from_slice(&encoded).unwrap_or_else(|e| panic!("decode: {e}"));
    assert_eq!(decoded, built_extras);

    let restored_meta = parse_info_bytes(
        decoded
            .raw_info_bytes
            .as_deref()
            .unwrap_or_else(|| panic!("missing raw_info_bytes")),
    )
    .unwrap_or_else(|e| panic!("parse_info_bytes: {e}"));
    cfg.initial_final_save_path = decoded.final_save_path.clone();
    cfg.initial_quarantine_reason = decoded.quarantine_reason.clone();
    cfg.initial_awaiting_file_selection = decoded.awaiting_file_selection;
    cfg.pause_on_metadata = decoded.pause_on_metadata;
    cfg.initial_file_priorities = Some(decoded.file_priorities.clone());
    let (restored, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: tid,
            generation: 2,
            local_peer_id: PeerId([9_u8; 20]),
            save_path: "/staging".to_owned(),
        },
        restored_meta,
        None,
        Vec::new(),
        cfg,
        &IpBlocklist::default(),
        2_000,
    )
    .unwrap_or_else(|e| panic!("restored from_metainfo: {e}"));
    assert_eq!(restored.build_extras_record(), built_extras);

    // Also verify session-level magnet extras persistence & deletion on remove_torrent.
    let harness = SimNetHarness::new(0x2222_3333);
    let clock = harness.clock();
    let session = start_test_session(
        &harness,
        &clock,
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        Ipv4Addr::new(10, 44, 0, 3),
        false,
        "/downloads",
    )
    .await;

    let magnet = parse_magnet_uri(
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=AuditTest&tr=https%3A%2F%2Ftracker.example%2Fannounce",
    )
    .unwrap_or_else(|e| panic!("parse_magnet_uri: {e}"));
    let mid = TorrentId(88);
    session
        .add_magnet(mid, "/downloads", magnet, None)
        .await
        .unwrap_or_else(|e| panic!("add_magnet: {e}"));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let saved = session
        .state()
        .load_meta(&format!("torrent_extras:{}", mid.0))
        .await
        .unwrap_or_else(|e| panic!("load_meta magnet: {e}"))
        .unwrap_or_else(|| panic!("magnet extras missing"));
    let mag_extras: TorrentExtrasRecord =
        serde_json::from_slice(&saved).unwrap_or_else(|e| panic!("decode magnet extras: {e}"));
    assert!(mag_extras.raw_info_bytes.is_none());
    let uri = mag_extras
        .magnet_uri
        .as_deref()
        .unwrap_or_else(|| panic!("magnet_uri missing"));
    assert!(uri.contains("urn:btih:0123456789abcdef0123456789abcdef01234567"));
    assert!(uri.contains("tracker.example"));

    session
        .remove_torrent(mid, false)
        .await
        .unwrap_or_else(|e| panic!("remove_torrent: {e}"));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let after_rm = session
        .state()
        .load_meta(&format!("torrent_extras:{}", mid.0))
        .await
        .unwrap_or_else(|e| panic!("load_meta after remove: {e}"));
    assert!(
        after_rm.is_none(),
        "torrent_extras must be deleted on remove"
    );

    session.shutdown().await;
}

#[tokio::test]
async fn vpn_nat_pmp_and_state_helpers_on_session_handle() {
    let harness = SimNetHarness::new(0x3333_4444);
    let clock = harness.clock();

    let clearnet_session = start_test_session(
        &harness,
        &clock,
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        Ipv4Addr::new(10, 44, 0, 4),
        true,
        "/downloads",
    )
    .await;
    assert!(!clearnet_session.is_vpn_nat_pmp_enabled());
    assert!(clearnet_session.state().load_meta("missing").await.is_ok());
    clearnet_session.shutdown().await;

    let vpn_session = start_test_session(
        &harness,
        &clock,
        CompartmentPolicy::VpnInterface {
            if_name: "wg0".to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg0",
        Ipv4Addr::new(10, 44, 0, 5),
        true,
        "/downloads",
    )
    .await;
    assert!(vpn_session.is_vpn_nat_pmp_enabled());
    vpn_session.shutdown().await;
}

#[test]
fn incremental_motw_triggers_once_all_pieces_of_risky_file_pass() {
    // piece 0..1: media.mkv (20_000 bytes -> pieces 0, 1)
    // piece 1..2: payload.exe (20_000 bytes -> spans pieces 1 and 2)
    // piece 2: skipped.bat (2_000 bytes -> deselected with priority 0)
    let (_raw, meta) = build_multi_file_torrent(
        &[
            ("media.mkv", 20_000),
            ("payload.exe", 20_000),
            ("skipped.bat", 2_000),
        ],
        None,
    );
    let cfg = SwarmInitConfig {
        initial_file_priorities: Some(vec![4, 4, 0]),
        ..SwarmInitConfig::default()
    };
    let (mut swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(44),
            generation: 1,
            local_peer_id: PeerId([3_u8; 20]),
            save_path: "/downloads".to_owned(),
        },
        meta,
        None,
        Vec::new(),
        cfg,
        &IpBlocklist::default(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("from_metainfo: {e}"));

    // Piece 0 passes: only media.mkv (non-risky), payload.exe hasn't finished.
    let picker = swarm
        .picker
        .as_mut()
        .unwrap_or_else(|| panic!("picker missing"));
    assert!(picker.piece_passed(0).is_ok());
    assert!(swarm.completed_risky_files_for_piece(0).is_empty());

    // Piece 1 passes: media.mkv finishes (not risky), payload.exe still needs piece 2.
    let picker = swarm
        .picker
        .as_mut()
        .unwrap_or_else(|| panic!("picker missing"));
    assert!(picker.piece_passed(1).is_ok());
    assert!(swarm.completed_risky_files_for_piece(1).is_empty());

    // Piece 2 passes: payload.exe is now complete (pieces 1 & 2) -> returned once; skipped.bat ignored.
    let picker = swarm
        .picker
        .as_mut()
        .unwrap_or_else(|| panic!("picker missing"));
    assert!(picker.piece_passed(2).is_ok());
    assert_eq!(
        swarm.completed_risky_files_for_piece(2),
        vec!["payload.exe".to_owned()]
    );

    // Subsequent call for the same file must not re-stamp.
    assert!(swarm.completed_risky_files_for_piece(2).is_empty());
    assert!(swarm.completed_risky_files_for_piece(1).is_empty());
}

#[tokio::test]
async fn resume_torrent_rejects_while_awaiting_file_selection() {
    let harness = SimNetHarness::new(0x4444_5555);
    let clock = harness.clock();
    let session = start_test_session(
        &harness,
        &clock,
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        Ipv4Addr::new(10, 44, 0, 3),
        false,
        "/downloads",
    )
    .await;

    let (_raw, meta) = build_multi_file_torrent(&[("vid.mkv", 20_000)], None);
    let tid = TorrentId(55);
    let mut cfg = session.default_swarm_config();
    cfg.initial_awaiting_file_selection = true;
    let rec = TorrentResumeRecord {
        paused: true,
        ..TorrentResumeRecord::new(
            tid,
            meta.info_hashes,
            "/downloads",
            u32::try_from(meta.piece_count()).unwrap_or(0),
        )
    };
    session
        .add_torrent_with_resume(tid, "/downloads", meta, Some(rec), Vec::new(), Some(cfg))
        .await
        .unwrap_or_else(|e| panic!("add_torrent_with_resume: {e}"));

    let err = session
        .resume_torrent(tid)
        .await
        .err()
        .unwrap_or_else(|| panic!("plain resume while awaiting_file_selection must fail"));
    assert!(matches!(
        err,
        CoreError::Metainfo(MetainfoError::InvalidV2Layout(ref msg))
            if msg.contains("awaiting file selection")
    ));

    let snap = session
        .torrent_status(tid)
        .await
        .unwrap_or_else(|| panic!("status missing"));
    assert!(snap.paused && snap.awaiting_file_selection);

    // Explicit selection clears awaiting_file_selection and resumes cleanly.
    session
        .set_selected_files(tid, vec![0], true)
        .await
        .unwrap_or_else(|e| panic!("set_selected_files: {e}"));
    let snap_after = session
        .torrent_status(tid)
        .await
        .unwrap_or_else(|| panic!("status missing after selection"));
    assert!(!snap_after.paused && !snap_after.awaiting_file_selection);

    session.shutdown().await;
}

struct MockTrackerBackend;

impl TrackerBackend for MockTrackerBackend {
    fn should_skip(&self, _url: &str, _is_private: bool, _policy: &CompartmentPolicy) -> bool {
        false
    }

    fn announce<'a>(
        &'a self,
        _url: &'a str,
        _req: AnnounceRequest,
    ) -> BoxFuture<'a, Result<AnnounceResponse, TrackerError>> {
        Box::pin(async { Err(TrackerError::TimedOut) })
    }
}

#[test]
fn update_external_port_propagates_to_tracker_listen_endpoints() {
    let (_raw, meta) = build_multi_file_torrent(
        &[("file.bin", 16_384)],
        Some("https://tracker.example/announce"),
    );
    let cfg = SwarmInitConfig {
        listen_port: 6881,
        listen_endpoints: vec![ListenEndpoint::local(
            1,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)), 6881),
        )],
        ..SwarmInitConfig::default()
    };
    let (mut swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(101),
            generation: 1,
            local_peer_id: PeerId([7_u8; 20]),
            save_path: "/downloads".to_owned(),
        },
        meta,
        None,
        Vec::new(),
        cfg,
        &IpBlocklist::default(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("from_metainfo: {e}"));

    swarm.update_external_port(51_820, 2_000);

    let policy = CompartmentPolicy::VpnInterface {
        if_name: "wg0".to_owned(),
        address_family: AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let backend = MockTrackerBackend;
    let ts = swarm
        .tracker_state
        .as_mut()
        .unwrap_or_else(|| panic!("tracker_state missing"));
    let jobs = ts.collect_due_announces(2_000, &policy, &backend, None);
    assert_eq!(jobs.len(), 1);
    let job = jobs
        .first()
        .unwrap_or_else(|| panic!("missing announce job"));
    assert_eq!(job.req.port, 51_820);
    assert_eq!(job.endpoint.addr.map(|a| a.port()), Some(51_820));
}
