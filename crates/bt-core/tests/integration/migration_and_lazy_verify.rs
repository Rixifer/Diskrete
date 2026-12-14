//! Integration tests for pure-Rust qBittorrent/Transmission migration scanning
//! and lazy verify-before-first-upload enforcement.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bt_bencode::{BencodeValue, encode_value};
use bt_core::peer_conn::{PeerTransportKind, PeerTxCmd};
use bt_core::peer_table::PeerKey;
use bt_core::{
    MigrationItemAction, MigrationScanOptions, MigrationSourceKind, PathRemapRule, PeerId,
    SwarmEffect, SwarmEvent, SwarmIdentity, SwarmInitConfig, TorrentId, TorrentSwarm,
    apply_path_remaps, scan_client_directory,
};
use bt_disk::VerifyResult;
use bt_metainfo::{TorrentMetainfo, parse_torrent};
use bt_state::{CompactBitfield, TorrentResumeRecord};
use bt_wire::{IpBlocklist, PeerHandshake, PeerMessage, PeerWireEvent};
use sha1::{Digest as _, Sha1};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(label: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("diskrete-mig-{label}-{pid}-{seq}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {} failed: {e}", dir.display()));
    dir
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

fn build_v1_torrent_bytes(
    name: &str,
    piece_length: u32,
    files: &[(&str, u8, usize)],
    is_private: bool,
) -> (Vec<u8>, TorrentMetainfo) {
    let mut stream = Vec::new();
    let mut file_dicts = Vec::new();
    for &(rel, fill_byte, len) in files {
        let data = vec![fill_byte; len];
        stream.extend_from_slice(&data);
        let mut f_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        f_map.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(len).unwrap_or(0)),
        );
        let path_list: Vec<BencodeValue> = rel
            .split('/')
            .map(|s| BencodeValue::Bytes(s.as_bytes().to_vec()))
            .collect();
        f_map.insert(b"path".to_vec(), BencodeValue::List(path_list));
        file_dicts.push(BencodeValue::Dict(f_map));
    }

    let pl_usize = usize::try_from(piece_length).unwrap_or(16_384);
    let mut pieces = Vec::new();
    for chunk in stream.chunks(pl_usize) {
        let h: [u8; 20] = Sha1::digest(chunk).into();
        pieces.extend_from_slice(&h);
    }

    let mut info_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    if files.len() == 1 && files.first().is_some_and(|f| f.0 == name) {
        info_map.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(stream.len()).unwrap_or(0)),
        );
    } else {
        info_map.insert(b"files".to_vec(), BencodeValue::List(file_dicts));
    }
    info_map.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info_map.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_length)),
    );
    info_map.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));
    if is_private {
        info_map.insert(b"private".to_vec(), BencodeValue::Int(1));
    }

    let mut root_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    root_map.insert(
        b"announce".to_vec(),
        BencodeValue::Bytes(b"https://tracker.example/announce".to_vec()),
    );
    root_map.insert(b"info".to_vec(), BencodeValue::Dict(info_map));

    let raw = encode_value(&BencodeValue::Dict(root_map));
    let meta = parse_torrent(&raw).unwrap_or_else(|e| panic!("parse_torrent failed: {e}"));
    (raw, meta)
}

fn write_file_bytes(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
    }
    std::fs::write(path, data).unwrap_or_else(|e| panic!("write {} failed: {e}", path.display()));
}

#[test]
fn qbittorrent_scan_parses_fastresume_categories_remaps_and_isolates_corrupt_entries() {
    let root = unique_temp_dir("qbt");
    let bt_backup = root.join("BT_backup");
    let new_media_dir = root.join("nas_media");
    let iso_dest = new_media_dir.join("isos");
    std::fs::create_dir_all(&bt_backup).unwrap_or_else(|e| panic!("mkdir bt_backup: {e}"));
    std::fs::create_dir_all(&iso_dest).unwrap_or_else(|e| panic!("mkdir iso_dest: {e}"));

    // Categories JSON mapping /data/isos -> <new_media_dir>/isos
    let cat_json = serde_json::json!({
        "linux-isos": { "save_path": "/data/isos" },
        "movies": { "save_path": "/data/movies" }
    });
    write_file_bytes(
        &root.join("categories.json"),
        serde_json::to_vec(&cat_json).unwrap_or_default().as_slice(),
    );

    // Item 1: Partial 4-piece multi-file torrent with file_remaps, tags, stats, and private=1
    let (raw1, meta1) = build_v1_torrent_bytes(
        "ubuntu-pack",
        16_384,
        &[
            ("orig/disk1.iso", 0x11, 32_768),
            ("orig/notes.txt", 0x22, 32_768),
        ],
        true,
    );
    let h1 = lower_hex(&meta1.info_hashes.primary_v1_or_truncated().0);
    // Remapped payload present on disk under nas_media/isos/ubuntu-pack/renamed/disk1.iso
    write_file_bytes(
        &iso_dest
            .join("ubuntu-pack")
            .join("renamed")
            .join("disk1.iso"),
        &[0x11; 32_768],
    );
    write_file_bytes(&bt_backup.join(format!("{h1}.torrent")), &raw1);
    let mut fr1: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    fr1.insert(
        b"info-hash".to_vec(),
        BencodeValue::Bytes(meta1.info_hashes.primary_v1_or_truncated().0.to_vec()),
    );
    fr1.insert(
        b"qBt-savePath".to_vec(),
        BencodeValue::Bytes(b"/data/isos".to_vec()),
    );
    fr1.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![1, 0, 1, 0]));
    fr1.insert(
        b"qBt-category".to_vec(),
        BencodeValue::Bytes(b"linux-isos".to_vec()),
    );
    fr1.insert(
        b"qBt-tags".to_vec(),
        BencodeValue::List(vec![
            BencodeValue::Bytes(b"seed".to_vec()),
            BencodeValue::Bytes(b"private".to_vec()),
        ]),
    );
    fr1.insert(b"total_uploaded".to_vec(), BencodeValue::Int(4_096));
    fr1.insert(b"total_downloaded".to_vec(), BencodeValue::Int(32_768));
    fr1.insert(b"sequential_download".to_vec(), BencodeValue::Int(1));
    fr1.insert(
        b"mapped_files".to_vec(),
        BencodeValue::List(vec![
            BencodeValue::Bytes(b"ubuntu-pack/renamed/disk1.iso".to_vec()),
            BencodeValue::Bytes(b"../escape.txt".to_vec()),
        ]),
    );
    fr1.insert(
        b"file_priority".to_vec(),
        BencodeValue::List(vec![BencodeValue::Int(4), BencodeValue::Int(0)]),
    );
    write_file_bytes(
        &bt_backup.join(format!("{h1}.fastresume")),
        &encode_value(&BencodeValue::Dict(fr1)),
    );

    // Item 2: Duplicate already in Diskrete
    let (raw2, meta2) =
        build_v1_torrent_bytes("dup.bin", 16_384, &[("dup.bin", 0x33, 16_384)], false);
    let h2 = lower_hex(&meta2.info_hashes.primary_v1_or_truncated().0);
    write_file_bytes(&bt_backup.join(format!("{h2}.torrent")), &raw2);
    let mut fr2: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    fr2.insert(
        b"save_path".to_vec(),
        BencodeValue::Bytes(b"/data/isos".to_vec()),
    );
    fr2.insert(b"seed_mode".to_vec(), BencodeValue::Int(1));
    write_file_bytes(
        &bt_backup.join(format!("{h2}.fastresume")),
        &encode_value(&BencodeValue::Dict(fr2)),
    );

    // Item 3: Missing destination path + corrupt fastresume isolation
    let (raw3, meta3) =
        build_v1_torrent_bytes("broken.bin", 16_384, &[("broken.bin", 0x44, 16_384)], false);
    let h3 = lower_hex(&meta3.info_hashes.primary_v1_or_truncated().0);
    write_file_bytes(&bt_backup.join(format!("{h3}.torrent")), &raw3);
    write_file_bytes(
        &bt_backup.join(format!("{h3}.fastresume")),
        b"not-valid-bencode",
    );

    let mut existing = HashSet::new();
    existing.insert(h2.clone());

    let opts = MigrationScanOptions {
        source_kind: MigrationSourceKind::Auto,
        path_remaps: vec![PathRemapRule {
            from_prefix: "/data".to_owned(),
            to_prefix: new_media_dir.to_string_lossy().into_owned(),
        }],
        trust_fastresume_bitfield: true,
        lazy_verify_before_upload: true,
        force_paused: false,
        skip_missing_paths: false,
    };

    // Boundary check: /data2 must never match /data.
    assert_eq!(
        apply_path_remaps("/data2/keep", &opts.path_remaps),
        "/data2/keep"
    );

    let plan = scan_client_directory(&root, &existing, &opts)
        .unwrap_or_else(|e| panic!("scan_client_directory failed: {e}"));
    assert_eq!(plan.summary.detected_kind, MigrationSourceKind::QBittorrent);
    assert_eq!(plan.summary.total_found, 3);
    assert_eq!(plan.summary.ready_count, 1);
    assert_eq!(plan.summary.already_exists_count, 1);
    assert_eq!(plan.summary.error_count, 1);
    assert_eq!(plan.summary.private_count, 1);
    assert_eq!(plan.summary.categories.len(), 2);

    let ready_entry = plan
        .entries
        .iter()
        .find(|e| e.preview.action == MigrationItemAction::ImportReady)
        .unwrap_or_else(|| panic!("expected ready entry"));
    assert_eq!(ready_entry.preview.have_pieces, 2);
    assert_eq!(ready_entry.preview.piece_count, 4);
    assert!(ready_entry.preview.payload_present);
    assert!(ready_entry.preview.sequential);
    assert_eq!(ready_entry.preview.uploaded_bytes, 4_096);
    assert_eq!(ready_entry.preview.downloaded_bytes, 32_768);
    assert_eq!(ready_entry.preview.category.as_deref(), Some("linux-isos"));
    assert_eq!(
        ready_entry.preview.tags,
        vec!["private".to_owned(), "seed".to_owned()]
    );
    assert_eq!(
        ready_entry.file_remaps.get(&0).map(String::as_str),
        Some("ubuntu-pack/renamed/disk1.iso")
    );
    // Traversal remap "../escape.txt" must be dropped safely.
    assert!(!ready_entry.file_remaps.contains_key(&1));
    assert!(!ready_entry.preview.warnings.is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn transmission_scan_parses_all_none_and_partial_bitfields_with_dnd_priorities() {
    let root = unique_temp_dir("tr");
    let resume_dir = root.join("resume");
    let torrents_dir = root.join("torrents");
    let dest_dir = root.join("tr_downloads");
    std::fs::create_dir_all(&resume_dir).unwrap_or_else(|e| panic!("mkdir resume: {e}"));
    std::fs::create_dir_all(&torrents_dir).unwrap_or_else(|e| panic!("mkdir torrents: {e}"));
    std::fs::create_dir_all(&dest_dir).unwrap_or_else(|e| panic!("mkdir dest: {e}"));

    // Transmission 3.x stem pairing: <name>.<16hex>
    let (raw_a, meta_a) = build_v1_torrent_bytes(
        "album",
        16_384,
        &[("track1.flac", 0x55, 16_384), ("bonus.txt", 0x66, 16_384)],
        false,
    );
    let h_a = lower_hex(&meta_a.info_hashes.primary_v1_or_truncated().0);
    let short_a = h_a.get(..16).unwrap_or("");
    let stem_a = format!("album.{short_a}");
    write_file_bytes(&torrents_dir.join(format!("{stem_a}.torrent")), &raw_a);
    write_file_bytes(&dest_dir.join("album").join("track1.flac"), &[0x55; 16_384]);

    let mut prog_a: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    prog_a.insert(b"have".to_vec(), BencodeValue::Bytes(b"all".to_vec()));
    let mut tr_a: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    tr_a.insert(
        b"destination".to_vec(),
        BencodeValue::Bytes(dest_dir.to_string_lossy().as_bytes().to_vec()),
    );
    tr_a.insert(b"progress".to_vec(), BencodeValue::Dict(prog_a));
    tr_a.insert(b"paused".to_vec(), BencodeValue::Int(0));
    tr_a.insert(b"uploaded".to_vec(), BencodeValue::Int(8_192));
    tr_a.insert(
        b"labels".to_vec(),
        BencodeValue::List(vec![BencodeValue::Bytes(b"music".to_vec())]),
    );
    tr_a.insert(
        b"dnd".to_vec(),
        BencodeValue::List(vec![BencodeValue::Int(0), BencodeValue::Int(1)]),
    );
    tr_a.insert(
        b"priority".to_vec(),
        BencodeValue::List(vec![BencodeValue::Int(1), BencodeValue::Int(-1)]),
    );
    write_file_bytes(
        &resume_dir.join(format!("{stem_a}.resume")),
        &encode_value(&BencodeValue::Dict(tr_a)),
    );

    // Transmission 4.x pairing + raw 1-byte bitfield (only piece 0 of 2)
    let (raw_b, meta_b) = build_v1_torrent_bytes(
        "partial.bin",
        16_384,
        &[("partial.bin", 0x77, 32_768)],
        false,
    );
    let h_b = lower_hex(&meta_b.info_hashes.primary_v1_or_truncated().0);
    write_file_bytes(&torrents_dir.join(format!("{h_b}.torrent")), &raw_b);
    write_file_bytes(&dest_dir.join("partial.bin"), &[0x77; 16_384]);
    let mut prog_b: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    prog_b.insert(b"have".to_vec(), BencodeValue::Bytes(vec![0x80]));
    let mut tr_b: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    tr_b.insert(
        b"destination".to_vec(),
        BencodeValue::Bytes(dest_dir.to_string_lossy().as_bytes().to_vec()),
    );
    tr_b.insert(b"progress".to_vec(), BencodeValue::Dict(prog_b));
    tr_b.insert(b"paused".to_vec(), BencodeValue::Int(1));
    write_file_bytes(
        &resume_dir.join(format!("{h_b}.resume")),
        &encode_value(&BencodeValue::Dict(tr_b)),
    );

    let plan = scan_client_directory(&root, &HashSet::new(), &MigrationScanOptions::default())
        .unwrap_or_else(|e| panic!("scan transmission failed: {e}"));
    assert_eq!(
        plan.summary.detected_kind,
        MigrationSourceKind::Transmission
    );
    assert_eq!(plan.summary.total_found, 2);
    assert_eq!(plan.summary.ready_count, 2);

    let entry_a = plan
        .entries
        .iter()
        .find(|e| e.preview.name == "album")
        .unwrap_or_else(|| panic!("missing album entry"));
    assert_eq!(entry_a.preview.have_pieces, 2);
    assert_eq!(
        entry_a.file_priorities.as_deref(),
        Some([7_u8, 0_u8].as_slice())
    );
    assert_eq!(entry_a.preview.tags, vec!["music".to_owned()]);
    assert_eq!(entry_a.preview.uploaded_bytes, 8_192);

    let entry_b = plan
        .entries
        .iter()
        .find(|e| e.preview.name == "partial.bin")
        .unwrap_or_else(|| panic!("missing partial entry"));
    assert_eq!(entry_b.preview.have_pieces, 1);
    assert_eq!(entry_b.preview.piece_count, 2);
    assert!(entry_b.preview.paused);

    let _ = std::fs::remove_dir_all(&root);
}

fn setup_connected_lazy_seed(num_pieces: u32) -> (TorrentSwarm, PeerKey) {
    let len = usize::try_from(num_pieces)
        .unwrap_or(1)
        .saturating_mul(16_384);
    let (_raw, meta) =
        build_v1_torrent_bytes("lazy.bin", 16_384, &[("lazy.bin", 0x99, len)], false);
    let mut bf = CompactBitfield::new(num_pieces);
    for p in 0..num_pieces {
        let _ = bf.set(p, true);
    }
    let mut resume =
        TorrentResumeRecord::new(TorrentId(91), meta.info_hashes, "/sim/lazy", num_pieces);
    resume.have_bitfield = bf.clone().into_bytes();

    let mut cfg = SwarmInitConfig {
        initial_unverified_upload_bits: Some(bf.into_bytes()),
        ..SwarmInitConfig::default()
    };
    cfg.choke_config.unchoke_interval_ms = 60_000;

    let (mut swarm, _init_eff) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(91),
            generation: 1,
            local_peer_id: PeerId([7_u8; 20]),
            save_path: "/sim/lazy".to_owned(),
        },
        meta,
        Some(&resume),
        Vec::new(),
        cfg,
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("from_metainfo failed: {e}"));

    assert_eq!(swarm.unverified_upload_piece_count(), num_pieces);

    let pk = PeerKey(1);
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let _ = swarm.on_peer_connected(
        pk,
        SocketAddr::from(([198, 51, 100, 10], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx,
        1_010,
    );
    let hs = PeerHandshake::new(
        swarm.info_hashes.primary_v1_or_truncated(),
        PeerId([8_u8; 20]),
    );
    let _ = swarm.on_peer_events(
        pk,
        vec![
            PeerWireEvent::HandshakeCompleted(hs),
            PeerWireEvent::Interested,
        ],
        &bt_core::CompartmentPolicy::Clearnet {
            dns_policy: bt_core::DnsPolicy::InterfaceDnsOnly,
        },
        &IpBlocklist::new(),
        1_020,
    );
    // Unchoke peer cleanly before sending requests.
    if let Some(p) = swarm.active_peers.get_mut(&pk) {
        p.am_choking = false;
    }
    (swarm, pk)
}

#[test]
fn lazy_verify_before_first_upload_verifies_once_and_never_rehashes_on_second_request() {
    let (mut swarm, pk) = setup_connected_lazy_seed(2);
    let policy = bt_core::CompartmentPolicy::Clearnet {
        dns_policy: bt_core::DnsPolicy::InterfaceDnsOnly,
    };
    let bl = IpBlocklist::new();

    // First Request on piece 0 triggers VerifyPieceOnDisk and ZERO ReadBlockForUpload.
    let eff1 = swarm.on_peer_events(
        pk,
        vec![PeerWireEvent::Request {
            index: 0,
            begin: 0,
            length: 16_384,
            via_allowed_fast: false,
        }],
        &policy,
        &bl,
        1_050,
    );
    assert!(
        eff1.iter()
            .any(|e| matches!(e, SwarmEffect::VerifyPieceOnDisk { piece: 0, .. })),
        "first request on fast-imported piece must verify on disk first"
    );
    assert!(
        !eff1
            .iter()
            .any(|e| matches!(e, SwarmEffect::ReadBlockForUpload { .. })),
        "unverified piece must never schedule ReadBlockForUpload before passing verification"
    );

    // Verification passes -> clears piece 0 lazy bit, reads block, and persists extras.
    let eff_pass = swarm.on_piece_verified(0, Ok(VerifyResult::V1Passed(0)), 1_060);
    assert_eq!(swarm.unverified_upload_piece_count(), 1);
    assert!(eff_pass.iter().any(|e| matches!(
        e,
        SwarmEffect::ReadBlockForUpload {
            piece: 0,
            begin: 0,
            length: 16_384,
            ..
        }
    )));
    assert!(
        eff_pass
            .iter()
            .any(|e| matches!(e, SwarmEffect::PersistExtras(_)))
    );

    // Second Request on already-verified piece 0 reads directly with zero VerifyPieceOnDisk.
    let eff2 = swarm.on_peer_events(
        pk,
        vec![PeerWireEvent::Request {
            index: 0,
            begin: 0,
            length: 16_384,
            via_allowed_fast: false,
        }],
        &policy,
        &bl,
        1_070,
    );
    assert!(
        !eff2
            .iter()
            .any(|e| matches!(e, SwarmEffect::VerifyPieceOnDisk { .. })),
        "already verified piece must not re-verify on subsequent uploads"
    );
    assert!(
        eff2.iter()
            .any(|e| matches!(e, SwarmEffect::ReadBlockForUpload { piece: 0, .. }))
    );
}

#[test]
fn lazy_verify_rejects_and_unmarks_corrupt_piece_without_serving_bytes() {
    let (mut swarm, pk) = setup_connected_lazy_seed(1);
    let policy = bt_core::CompartmentPolicy::Clearnet {
        dns_policy: bt_core::DnsPolicy::InterfaceDnsOnly,
    };
    let bl = IpBlocklist::new();

    let eff1 = swarm.on_peer_events(
        pk,
        vec![PeerWireEvent::Request {
            index: 0,
            begin: 0,
            length: 16_384,
            via_allowed_fast: false,
        }],
        &policy,
        &bl,
        2_000,
    );
    assert!(
        eff1.iter()
            .any(|e| matches!(e, SwarmEffect::VerifyPieceOnDisk { piece: 0, .. }))
    );

    // Corrupt piece on disk fails verification -> NEVER serve bytes, unmark piece 0, and reject peer.
    let eff_fail = swarm.on_piece_verified(0, Ok(VerifyResult::V1Failed(0)), 2_010);
    assert!(
        !eff_fail
            .iter()
            .any(|e| matches!(e, SwarmEffect::ReadBlockForUpload { .. })),
        "corrupt fast-imported piece must NEVER emit ReadBlockForUpload"
    );
    assert!(!swarm.has_piece(0));
    assert_eq!(swarm.unverified_upload_piece_count(), 0);
    assert!(swarm.left_bytes > 0);
    assert!(eff_fail.iter().any(|e| matches!(
        e,
        SwarmEffect::SendPeerCmd(
            _,
            PeerTxCmd::SendMessage(PeerMessage::RejectRequest { index: 0, .. })
                | PeerTxCmd::ClearInboundRequest { index: 0, .. }
        )
    )));
    assert!(eff_fail.iter().any(|e| matches!(
        e,
        SwarmEffect::EmitEvent(SwarmEvent::PieceFailed { piece: 0, .. })
    )));
    assert!(
        eff_fail
            .iter()
            .any(|e| matches!(e, SwarmEffect::PersistResume(_)))
    );
    assert!(
        eff_fail
            .iter()
            .any(|e| matches!(e, SwarmEffect::PersistExtras(_)))
    );
}

#[cfg(unix)]
#[test]
fn unix_migration_scanner_rejects_symlinked_root_and_skips_symlinked_files() {
    use std::os::unix::fs::symlink;

    let root = unique_temp_dir("symlink");
    let real_src = root.join("real_src");
    let link_src = root.join("link_src");
    let bt_backup = real_src.join("BT_backup");
    let dest = root.join("dl");
    std::fs::create_dir_all(&bt_backup).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::create_dir_all(&dest).unwrap_or_else(|e| panic!("mkdir: {e}"));
    symlink(&real_src, &link_src).unwrap_or_else(|e| panic!("symlink dir: {e}"));

    // Symlinked source root must fail closed.
    let err = scan_client_directory(&link_src, &HashSet::new(), &MigrationScanOptions::default())
        .err()
        .unwrap_or_else(|| panic!("expected symlink source_dir error"));
    assert!(err.to_string().contains("symlink"));

    // Symlinked .fastresume inside real_src/BT_backup must be skipped safely.
    let (raw1, meta1) =
        build_v1_torrent_bytes("real.bin", 16_384, &[("real.bin", 0x11, 16_384)], false);
    let h1 = lower_hex(&meta1.info_hashes.primary_v1_or_truncated().0);
    write_file_bytes(&bt_backup.join(format!("{h1}.torrent")), &raw1);
    let outside_fr = root.join("outside.fastresume");
    let mut fr_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    fr_map.insert(
        b"qBt-savePath".to_vec(),
        BencodeValue::Bytes(dest.to_string_lossy().as_bytes().to_vec()),
    );
    write_file_bytes(&outside_fr, &encode_value(&BencodeValue::Dict(fr_map)));
    symlink(&outside_fr, bt_backup.join(format!("{h1}.fastresume")))
        .unwrap_or_else(|e| panic!("symlink file: {e}"));

    let plan = scan_client_directory(
        &real_src,
        &HashSet::new(),
        &MigrationScanOptions {
            source_kind: MigrationSourceKind::QBittorrent,
            ..MigrationScanOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("scan real_src failed: {e}"));
    assert_eq!(plan.summary.total_found, 0);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn m2_preview_scan_omits_raw_torrent_bytes_and_remaps_unc_case_insensitively() {
    let root = unique_temp_dir("m2_preview_unc");
    let bt_backup = root.join("BT_backup");
    let save_dir = root.join("save");
    std::fs::create_dir_all(&bt_backup).unwrap_or_else(|e| panic!("mkdir bt_backup: {e}"));
    std::fs::create_dir_all(&save_dir).unwrap_or_else(|e| panic!("mkdir save: {e}"));

    let (raw, meta) = build_v1_torrent_bytes("m2.bin", 16_384, &[("m2.bin", 0x5A, 16_384)], false);
    let h = lower_hex(&meta.info_hashes.primary_v1_or_truncated().0);
    write_file_bytes(&bt_backup.join(format!("{h}.torrent")), &raw);

    let mut fr_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    fr_map.insert(
        b"qBt-savePath".to_vec(),
        BencodeValue::Bytes(b"\\\\FILE-SRV\\Share\\Downloads".to_vec()),
    );
    write_file_bytes(
        &bt_backup.join(format!("{h}.fastresume")),
        &encode_value(&BencodeValue::Dict(fr_map)),
    );

    let opts = MigrationScanOptions {
        source_kind: MigrationSourceKind::QBittorrent,
        path_remaps: vec![PathRemapRule {
            from_prefix: "\\\\file-srv\\share\\downloads".to_owned(),
            to_prefix: save_dir.to_string_lossy().into_owned(),
        }],
        ..MigrationScanOptions::default()
    };

    let parser: Arc<dyn bt_core::ParserBackend> = Arc::new(bt_core::InProcessParser);
    let preview_plan = bt_core::migration::scan_client_directory_async(
        root.clone(),
        HashSet::new(),
        opts.clone(),
        Arc::clone(&parser),
        true,
    )
    .await
    .unwrap_or_else(|e| panic!("preview scan failed: {e}"));
    assert_eq!(preview_plan.summary.total_found, 1);
    assert_eq!(
        preview_plan
            .entries
            .first()
            .map(|e| e.preview.remapped_save_path.as_str()),
        Some(save_dir.to_string_lossy().as_ref())
    );
    assert!(
        preview_plan
            .entries
            .iter()
            .all(|e| e.raw_torrent_bytes.is_none()),
        "preview-only scan must not retain raw_torrent_bytes in RAM"
    );

    let full_plan = bt_core::migration::scan_client_directory_async(
        root.clone(),
        HashSet::new(),
        opts,
        parser,
        false,
    )
    .await
    .unwrap_or_else(|e| panic!("full scan failed: {e}"));
    assert!(
        full_plan
            .entries
            .first()
            .is_some_and(|e| e.raw_torrent_bytes.is_some()),
        "non-preview scan for importable item retains raw_torrent_bytes"
    );

    let _ = std::fs::remove_dir_all(&root);
}
