//! Core Conformance Suite for `bt-core`:
//! - `PieceSlot` state machine, transient write races, endgame, Parole/Smart Ban, deadlines, and pad/overflow handling
//! - 16-shard `TorrentIndex` $O(1)$ lookup, `PeerTable`, & symmetric `ConnectionLimiter`
//! - Download/Seed chokers, 30 s optimistic rotation, 60 s anti-snub, BEP 16 super-seeding
//! - Queueing, 60 s slow-torrent hysteresis, low-seed boost, `MatchAny`/`MatchAll` share limits
//! - BEP 19 HTTP(S) Web Seeds (strict SSRF, IDNA, cross-origin redirects, BEP 47 virtual `.pad`)
//! - BEP 55 holepunch & Clearnet-only PCP/NAT-PMP/UPnP/LSD compartment isolation

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bt_bencode::BencodeValue;
use bt_core::{
    ChokeConfig, ChokeEngine, ConnectionLimiter, DEFAULT_CONTAINER_HEADER_BYTES,
    DownloadChokeAlgorithm, HolepunchAction, HolepunchManager, LsdService, NATPMP_PCP_PORT,
    NatBackendKind, NatMapper, NatProtocol, PeerChokeInput, PeerConnState, PeerSource, PeerTable,
    PickPeerContext, PickerConfig, PickerError, PiecePicker, PieceSlot, QueueConfig, QueueManager,
    QueuedTorrentSnapshot, SeedChokeAlgorithm, ShareLimitAction, ShareLimitMode, ShareLimitPolicy,
    SmartBan, SuperSeedState, TorrentIndex, TorrentQueueKind, WebSeedClient, WebSeedConfig,
    compute_container_header_pieces, decode_pcp_map_response, encode_pcp_unmap_request,
    mse_req2_hash, shard_for_torrent, smart_ban_block_digest, validate_upnp_gateway_url,
};
use bt_disk::{FileLayoutEntry, TorrentStorageLayout};
use bt_metainfo::{InfoHashSet, InfoHashV1, InfoHashV2, TorrentId, TorrentMetainfo, parse_torrent};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, NetError, NetTransport, PrivacyPolicy,
    ProxyKind, ProxyUdpMode, SimNetHarness, StrictTlsConfig, TransportStream,
};
use bt_sim::SimRng;
use bt_wire::{HolepunchMsg, HolepunchMsgType, IpBlocklist};
use sha1::{Digest as _, Sha1};

fn empty_tls() -> StrictTlsConfig {
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    tls
}

fn prng_bytes(seed: u64, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0_u8; len];
    SimRng::fill_pattern_at(seed, offset, &mut buf);
    buf
}

fn build_v1_torrent_with_pad(
    name: &str,
    piece_length: u32,
    specs: &[(&str, bool, u64, u64)], // (path, is_pad, seed, len)
    url_list: &[&str],
) -> (TorrentMetainfo, Vec<Vec<u8>>) {
    let mut full_stream = Vec::new();
    let mut file_data = Vec::new();
    let mut file_dicts = Vec::new();

    for &(fname, is_pad, seed, len) in specs {
        let len_usize = usize::try_from(len).unwrap_or(0);
        let data = if is_pad {
            vec![0_u8; len_usize]
        } else {
            prng_bytes(seed, 0, len_usize)
        };
        full_stream.extend_from_slice(&data);
        file_data.push(data);

        let mut f_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        if is_pad {
            f_map.insert(b"attr".to_vec(), BencodeValue::Bytes(b"p".to_vec()));
        }
        let i_len = i64::try_from(len).unwrap_or(0);
        f_map.insert(b"length".to_vec(), BencodeValue::Int(i_len));
        let path_list: Vec<BencodeValue> = fname
            .split('/')
            .map(|seg| BencodeValue::Bytes(seg.as_bytes().to_vec()))
            .collect();
        f_map.insert(b"path".to_vec(), BencodeValue::List(path_list));
        file_dicts.push(BencodeValue::Dict(f_map));
    }

    let pl_usize = usize::try_from(piece_length).unwrap_or(16_384);
    let mut pieces_cat = Vec::new();
    for chunk in full_stream.chunks(pl_usize) {
        let digest: [u8; 20] = Sha1::digest(chunk).into();
        pieces_cat.extend_from_slice(&digest);
    }

    let mut info_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    info_map.insert(b"files".to_vec(), BencodeValue::List(file_dicts));
    info_map.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info_map.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_length)),
    );
    info_map.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces_cat));

    let mut root_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    root_map.insert(b"info".to_vec(), BencodeValue::Dict(info_map));
    if let Some(first) = url_list.first() {
        root_map.insert(
            b"url-list".to_vec(),
            BencodeValue::Bytes(first.as_bytes().to_vec()),
        );
    }

    let encoded = bt_bencode::encode_value(&BencodeValue::Dict(root_map));
    let meta = parse_torrent(&encoded).unwrap_or_else(|e| panic!("parse_torrent failed: {e}"));
    (meta, file_data)
}

#[test]
fn pick_01_transient_write_race_and_seed_memory_shedding() {
    assert!(std::mem::size_of::<PieceSlot>() <= 8);

    let mut rng = SimRng::from_seed(0x51C0_0101);
    let piece_len = 32 * 1024; // 2 blocks per piece
    let total_size = u64::from(piece_len).saturating_mul(6);
    let mut picker = PiecePicker::new(total_size, piece_len, PickerConfig::default())
        .unwrap_or_else(|e| panic!("picker init failed: {e}"));

    assert!(picker.check_invariant().is_ok());

    // Simulate 3 peers: peer 1 has all, peer 2 & 3 omit piece 5 so piece 5 is rarest (`count == 1`).
    picker.inc_refcount_all();
    picker.inc_refcount_bitfield(|p| p != 5);
    picker.inc_refcount_bitfield(|p| p != 5);
    assert_eq!(picker.piece_availability(5), 1);
    assert_eq!(picker.piece_availability(0), 3);

    // Rarest-first must pick piece 5 first.
    let has_all = |_: u32| true;
    let ctx1 = PickPeerContext {
        peer_id: 1,
        has_piece: &has_all,
        on_parole: false,
        prefer_contiguous_blocks: 1,
        align_expanded_pieces: false,
        is_reverse: false,
        allow_endgame: false,
        now_ms: 10,
        preempt_window_ms: 200,
        peer_ewma_block_ms: None,
        suggested_pieces: &[],
    };
    let first_pick = picker.pick_pieces(&ctx1, 1, &mut rng);
    assert_eq!(first_pick.len(), 1);
    assert_eq!(first_pick.first().map(|b| b.piece), Some(5));
    assert!(picker.check_invariant().is_ok());

    // Partial-piece affinity: picking the next block continues piece 5 before starting another piece.
    let second_pick = picker.pick_pieces(&ctx1, 1, &mut rng);
    assert_eq!(second_pick.len(), 1);
    assert_eq!(second_pick.first().map(|b| b.piece), Some(5));
    assert!(picker.check_invariant().is_ok());

    // Transient write race:
    // Block 0 finishes (`Writing` -> `Finished`), block 1 enters `Writing`, then `piece_passed(5)` fires
    // BEFORE block 1 flushes (`PassedHashNotFlushed`), followed by `mark_as_finished(5, 1, ...)`!
    let _ = picker.mark_as_writing(5, 0, 1);
    let _ = picker.mark_as_finished(5, 0, Some(1));
    let _ = picker.mark_as_writing(5, 1, 1);
    assert!(picker.piece_passed(5).is_ok());
    assert!(picker.have_piece(5));
    assert!(!picker.is_piece_flushed(5));
    assert!(picker.check_invariant().is_ok());

    assert!(picker.mark_as_finished(5, 1, Some(1)).is_ok());
    assert!(picker.is_piece_flushed(5));
    assert!(picker.check_invariant().is_ok());

    // Full state-transition matrix over piece 2 verifying check_invariant() on every transition.
    assert!(picker.set_piece_priority(2, 0).is_ok());
    assert!(picker.check_invariant().is_ok());
    assert!(picker.set_piece_priority(2, 7).is_ok());
    assert!(picker.check_invariant().is_ok());
    picker.set_all_piece_priorities(0);
    assert!(picker.check_invariant().is_ok());
    picker.set_all_piece_priorities(4);
    assert!(picker.check_invariant().is_ok());

    let _ = picker.mark_as_writing(2, 0, 1);
    let _ = picker.mark_as_writing(2, 1, 1);
    assert!(picker.piece_passed(2).is_ok());
    assert!(picker.check_invariant().is_ok());

    // Write failure while in PassedHashNotFlushed must lock & un-have without panicking or breaking counters!
    assert!(picker.write_failed(2, 1).is_ok());
    assert!(picker.is_piece_locked(2));
    assert!(!picker.have_piece(2));
    assert!(picker.check_invariant().is_ok());

    assert!(picker.restore_piece(2, true).is_ok());
    assert!(!picker.is_piece_locked(2));
    assert!(picker.check_invariant().is_ok());

    // Seed memory shedding: pass every piece and verify picker frees all slot memory!
    for p in 0..picker.num_pieces() {
        let _ = picker.piece_passed(p);
    }
    assert!(picker.is_finished());
    assert!(picker.is_seeding());
    assert!(picker.is_seed_memory_shed());
    assert_eq!(picker.allocated_piece_bytes(), 0);
    assert!(picker.check_invariant().is_ok());

    // Re-allocating from seed mode via `we_dont_have` restores slot vectors cleanly.
    assert!(picker.we_dont_have(3).is_ok());
    assert!(!picker.is_seed_memory_shed());
    assert!(!picker.is_finished());
    assert!(!picker.have_piece(3));
    assert!(picker.have_piece(0));
    assert!(picker.check_invariant().is_ok());
}

#[test]
fn pick_02_endgame_parole_and_multi_entry_smart_ban() {
    let mut rng = SimRng::from_seed(0x51C0_0202);
    let piece_len = 64 * 1024; // 4 blocks per piece
    let total_size = u64::from(piece_len).saturating_mul(2);
    let mut picker = PiecePicker::new(total_size, piece_len, PickerConfig::default())
        .unwrap_or_else(|e| panic!("picker init failed: {e}"));
    picker.inc_refcount_all();
    picker.inc_refcount_all();
    picker.inc_refcount_all();

    let has_all = |_: u32| true;
    let ctx_peer1 = PickPeerContext {
        peer_id: 1,
        has_piece: &has_all,
        on_parole: false,
        prefer_contiguous_blocks: 1,
        align_expanded_pieces: false,
        is_reverse: false,
        allow_endgame: true,
        now_ms: 100,
        preempt_window_ms: 0,
        peer_ewma_block_ms: None,
        suggested_pieces: &[],
    };

    // Peer 1 requests all 8 unrequested blocks cleanly without entering endgame.
    let initial = picker.pick_pieces(&ctx_peer1, 8, &mut rng);
    assert_eq!(initial.len(), 8);
    assert!(initial.iter().all(|b| !b.is_endgame));

    // Peer 1 asking again cannot duplicate its own pending requests even with allow_endgame=true.
    let dup_same_peer = picker.pick_pieces(&ctx_peer1, 4, &mut rng);
    assert!(dup_same_peer.is_empty());

    // Peer 2 joins in endgame -> gets busy blocks (with is_endgame=true) and CANCEL returned for Peer 1!
    let ctx_peer2 = PickPeerContext {
        peer_id: 2,
        allow_endgame: true,
        ..ctx_peer1
    };
    let endgame_b = picker.pick_pieces(&ctx_peer2, 2, &mut rng);
    assert!(!endgame_b.is_empty());
    assert!(endgame_b.iter().all(|b| b.is_endgame));

    if let Some(first_busy) = endgame_b.first() {
        let cancels = picker
            .mark_as_writing(first_busy.piece, first_busy.block, 2)
            .unwrap_or_else(|e| panic!("mark_as_writing failed: {e}"));
        assert_eq!(cancels, vec![1]);
    }

    // Parole + Multi-Entry SmallVec Smart Ban.
    let mut smart_ban = SmartBan::default();
    let true_b0 = prng_bytes(1, 0, 16_384);
    let true_b1 = prng_bytes(1, 16_384, 16_384);
    let true_b2 = prng_bytes(1, 32_768, 16_384);
    let true_b3 = prng_bytes(1, 49_152, 16_384);
    let poison_b3 = prng_bytes(999, 49_152, 16_384);

    let attempt1 = vec![
        (0, 1, smart_ban_block_digest(&true_b0)),
        (1, 3, smart_ban_block_digest(&true_b1)),
        (2, 1, smart_ban_block_digest(&true_b2)),
        (3, 2, smart_ban_block_digest(&poison_b3)),
    ];
    let banned1 = smart_ban.record_failed_v1_piece(0, &attempt1);
    assert!(banned1.is_empty());
    assert!(smart_ban.is_on_parole(1));
    assert!(smart_ban.is_on_parole(2));
    assert!(smart_ban.is_on_parole(3));

    // Attempt 2: peer 3 retries block 3 honestly; SmallVec keeps BOTH (peer 2, poison_b3) and (peer 3, true_b3).
    let attempt2 = vec![
        (0, 1, smart_ban_block_digest(&true_b0)),
        (1, 1, smart_ban_block_digest(&true_b1)),
        (2, 3, smart_ban_block_digest(&true_b2)),
        (3, 3, smart_ban_block_digest(&true_b3)),
    ];
    let _ = smart_ban.record_failed_v1_piece(0, &attempt2);

    // Parole solo isolation: peer 2 (on parole) must NOT share Peer 1's partial piece,
    // and normal Peer 3 must share Peer 1's partial rather than Peer 2's parole piece!
    let _ = picker.we_dont_have(0);
    let _ = picker.we_dont_have(1);
    let peer1_pick = picker.pick_pieces(
        &PickPeerContext {
            peer_id: 1,
            on_parole: false,
            allow_endgame: false,
            ..ctx_peer1
        },
        1,
        &mut rng,
    );
    let peer1_piece = peer1_pick.first().map(|b| b.piece);
    assert!(peer1_piece.is_some());

    let parole_pick = picker.pick_pieces(
        &PickPeerContext {
            peer_id: 2,
            on_parole: true,
            allow_endgame: false,
            ..ctx_peer1
        },
        1,
        &mut rng,
    );
    assert_eq!(parole_pick.len(), 1);
    let parole_piece = parole_pick.first().map(|b| b.piece);
    assert!(parole_piece.is_some());
    assert_ne!(parole_piece, peer1_piece);

    let peer3_pick = picker.pick_pieces(
        &PickPeerContext {
            peer_id: 3,
            on_parole: false,
            allow_endgame: false,
            ..ctx_peer1
        },
        1,
        &mut rng,
    );
    assert_eq!(peer3_pick.first().map(|b| b.piece), peer1_piece);

    // Piece 0 passes with honest hashes -> convicts ONLY peer 2, keeping peers 1 & 3 unbanned!
    let true_hashes = vec![
        smart_ban_block_digest(&true_b0),
        smart_ban_block_digest(&true_b1),
        smart_ban_block_digest(&true_b2),
        smart_ban_block_digest(&true_b3),
    ];
    let convicted = smart_ban.on_v1_piece_passed(0, &true_hashes, &[1, 3]);
    assert_eq!(convicted, vec![2]);
    assert!(smart_ban.is_banned(2));
    assert!(!smart_ban.is_banned(1));
    assert!(!smart_ban.is_banned(3));

    let v2_banned = smart_ban.record_v2_corrupt_blocks([77]);
    assert_eq!(v2_banned, vec![77]);
    assert!(smart_ban.is_banned(77));
}

#[test]
fn pick_03_streaming_deadlines_and_seek_storm() {
    let mut rng = SimRng::from_seed(0x51C0_0303);
    let piece_len = 16 * 1024;
    let total_size = u64::from(piece_len).saturating_mul(100);
    let mut picker = PiecePicker::new(total_size, piece_len, PickerConfig::default())
        .unwrap_or_else(|e| panic!("picker init failed: {e}"));

    picker.inc_refcount_all();
    for _ in 0..4 {
        picker.inc_refcount_bitfield(|p| p < 80);
    }

    for p in 10..=15_u32 {
        let dl = 5_000_u64.saturating_add(u64::from(p).saturating_sub(10).saturating_mul(100));
        assert!(picker.set_piece_deadline(p, dl).is_ok());
    }

    let has_all = |_: u32| true;
    let ctx_a = PickPeerContext {
        peer_id: 1,
        has_piece: &has_all,
        on_parole: false,
        prefer_contiguous_blocks: 1,
        align_expanded_pieces: false,
        is_reverse: false,
        allow_endgame: false,
        now_ms: 1_000,
        preempt_window_ms: 500,
        peer_ewma_block_ms: Some(40),
        suggested_pieces: &[],
    };

    let picked = picker.pick_pieces(&ctx_a, 6, &mut rng);
    let picked_pieces: Vec<u32> = picked.iter().map(|b| b.piece).collect();
    assert_eq!(picked_pieces, vec![10, 11, 12, 13, 14, 15]);

    let ctx_b = PickPeerContext {
        peer_id: 2,
        now_ms: 4_700,
        ..ctx_a
    };
    let preempt = picker.pick_pieces(&ctx_b, 1, &mut rng);
    assert_eq!(preempt.len(), 1);
    assert_eq!(preempt.first().map(|b| b.piece), Some(10));

    let cancels = picker.cancel_deadlines_outside(50, 56);
    assert!(!cancels.is_empty());
    assert!(
        cancels
            .iter()
            .all(|(_, bid)| (10..=15).contains(&bid.piece))
    );

    for p in 50..=55_u32 {
        assert!(picker.set_piece_deadline(p, 8_000).is_ok());
    }
    let post_seek = picker.pick_pieces(
        &PickPeerContext {
            peer_id: 3,
            now_ms: 4_800,
            ..ctx_a
        },
        4,
        &mut rng,
    );
    let post_pieces: Vec<u32> = post_seek.iter().map(|b| b.piece).collect();
    assert_eq!(post_pieces, vec![50, 51, 52, 53]);
    assert!(picker.check_invariant().is_ok());
}

#[test]
fn pick_04_geometry_fuzz_bep47_pad_and_overflow_safety() {
    let mut rng = SimRng::from_seed(0x51C0_0404);
    let has_all = |_: u32| true;
    let ctx = PickPeerContext {
        peer_id: 10,
        has_piece: &has_all,
        on_parole: false,
        prefer_contiguous_blocks: 1,
        align_expanded_pieces: false,
        is_reverse: false,
        allow_endgame: false,
        now_ms: 0,
        preempt_window_ms: 0,
        peer_ewma_block_ms: None,
        suggested_pieces: &[],
    };

    // 1. Single-byte torrent (`total_size = 1`).
    let mut pk_1b = PiecePicker::new(1, 16_384, PickerConfig::default())
        .unwrap_or_else(|e| panic!("1-byte picker init failed: {e}"));
    pk_1b.inc_refcount_all();
    assert_eq!(pk_1b.num_pieces(), 1);
    assert_eq!(pk_1b.want_bytes(), 1);
    let b_1b = pk_1b.pick_pieces(&ctx, 4, &mut rng);
    assert_eq!(b_1b.len(), 1);
    assert_eq!(b_1b.first().map(|b| b.length), Some(1));
    assert!(pk_1b.check_invariant().is_ok());

    // 2. Sub-16KiB pieces (`piece_length = 8_192`, `block_size = 8_192`, short last piece = 3_616 B).
    let cfg_8k = PickerConfig {
        block_size: 8_192,
        ..PickerConfig::default()
    };
    let mut pk_8k = PiecePicker::new(20_000, 8_192, cfg_8k)
        .unwrap_or_else(|e| panic!("8k picker init failed: {e}"));
    pk_8k.inc_refcount_all();
    assert_eq!(pk_8k.num_pieces(), 3);
    assert_eq!(pk_8k.piece_bytes(2), 3_616);
    assert!(pk_8k.check_invariant().is_ok());

    // 3. BEP 47 partial/trailing/full pad pieces (`piece_length = 65_536`).
    let mut pk_pad = PiecePicker::new(
        65_536_u64.saturating_mul(3),
        65_536,
        PickerConfig::default(),
    )
    .unwrap_or_else(|e| panic!("pad picker init failed: {e}"));
    assert!(pk_pad.set_pad_bytes(0, 4_096).is_ok());
    assert!(pk_pad.set_pad_bytes(1, 32_768).is_ok());
    assert!(pk_pad.set_pad_bytes(2, 65_536).is_ok());

    pk_pad.inc_refcount_all();
    assert!(pk_pad.have_piece(2));
    assert!(pk_pad.is_piece_flushed(2));
    assert_eq!(pk_pad.want_bytes(), (65_536 - 4_096) + (65_536 - 32_768));

    let picked_pad = pk_pad.pick_pieces(&ctx, 16, &mut rng);
    let p0_blocks: Vec<u32> = picked_pad
        .iter()
        .filter(|b| b.piece == 0)
        .map(|b| b.block)
        .collect();
    let p1_blocks: Vec<u32> = picked_pad
        .iter()
        .filter(|b| b.piece == 1)
        .map(|b| b.block)
        .collect();
    let p2_blocks: Vec<u32> = picked_pad
        .iter()
        .filter(|b| b.piece == 2)
        .map(|b| b.block)
        .collect();
    assert_eq!(p0_blocks.len(), 4);
    assert_eq!(p1_blocks.len(), 2);
    assert!(p2_blocks.is_empty());
    assert!(pk_pad.check_invariant().is_ok());

    // 4. Max piece size guard & 4 TiB overflow-free u64 byte accounting.
    let over_err = PiecePicker::new(
        2 * 1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
        PickerConfig::default(),
    );
    assert!(matches!(
        over_err,
        Err(PickerError::PieceSizeExceedsLimit { .. })
    ));
    let over_custom = PiecePicker::new(
        32 * 1024 * 1024,
        32 * 1024 * 1024,
        PickerConfig {
            max_blocks_per_piece: 1024,
            ..PickerConfig::default()
        },
    );
    assert!(matches!(
        over_custom,
        Err(PickerError::PieceSizeExceedsLimit { .. })
    ));

    let four_tib = 4_u64.saturating_mul(1024 * 1024 * 1024 * 1024);
    let mut pk_big = PiecePicker::new(four_tib, 16 * 1024 * 1024, PickerConfig::default())
        .unwrap_or_else(|e| panic!("4TiB picker init failed: {e}"));
    assert_eq!(pk_big.want_bytes(), four_tib);
    assert_eq!(pk_big.remaining_want_bytes(), four_tib);
    pk_big.inc_refcount_all();
    pk_big.dec_refcount_split_seed(7);
    assert_eq!(pk_big.piece_availability(7), 0);
    assert_eq!(pk_big.piece_availability(8), 1);
    assert!(pk_big.check_invariant().is_ok());
}

#[test]
fn sharded_index_peer_table_and_connection_caps() {
    let mut shards = HashSet::new();
    for i in 0..64_u64 {
        shards.insert(shard_for_torrent(TorrentId(i), 16));
    }
    assert_eq!(shards.len(), 16);

    let mut idx = TorrentIndex::new();
    let v1 = InfoHashV1([0x11_u8; 20]);
    let v2 = InfoHashV2([0x22_u8; 32]);
    let tid = TorrentId(42);
    idx.insert(tid, InfoHashSet::Hybrid { v1, v2 }, 16)
        .unwrap_or_else(|e| panic!("index insert failed: {e}"));

    assert_eq!(idx.get_by_id(tid).map(|e| e.id), Some(tid));
    assert_eq!(idx.get_by_v1(&v1).map(|e| e.id), Some(tid));
    assert_eq!(idx.get_by_v2(&v2).map(|e| e.id), Some(tid));
    assert_eq!(
        idx.get_by_v2_truncated(&v2.truncated_v1()).map(|e| e.id),
        Some(tid)
    );
    assert_eq!(
        idx.get_by_mse_req2(&mse_req2_hash(&v1)).map(|e| e.id),
        Some(tid)
    );
    assert_eq!(
        idx.get_by_mse_req2(&mse_req2_hash(&v2.truncated_v1()))
            .map(|e| e.id),
        Some(tid)
    );

    let mut bl = IpBlocklist::new();
    let blocked_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    bl.add_ip(blocked_ip);

    let mut table = PeerTable::new(4);
    assert!(
        table
            .insert_or_get(SocketAddr::new(blocked_ip, 6881), PeerSource::Pex, &bl)
            .is_none()
    );

    let mapped_v6 = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped()),
        6881,
    );
    let plain_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 6881);
    let k1 = table.insert_or_get(mapped_v6, PeerSource::Dht, &bl);
    let k2 = table.insert_or_get(plain_v4, PeerSource::Tracker, &bl);
    assert!(k1.is_some() && k1 == k2);

    let trk_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)), 6881);
    let pex_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12)), 6881);
    let lsd_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 13)), 6881);
    let k_trk = table.insert_or_get(trk_peer, PeerSource::Tracker, &bl);
    let k_pex = table.insert_or_get(pex_peer, PeerSource::Pex, &bl);
    let k_lsd = table.insert_or_get(lsd_peer, PeerSource::Lsd, &bl);
    assert!(k_trk.is_some() && k_pex.is_some() && k_lsd.is_some());

    if let Some(k) = k_pex
        && let Some(e) = table.get_mut(k)
    {
        e.state = PeerConnState::Connected;
    }
    let dropped = table.enforce_private_lockdown();
    assert_eq!(dropped.len(), 1);
    assert_eq!(dropped.first().copied(), k_pex);
    // Candidates (DHT, LSD) purged automatically; removing disconnected PEX leaves only Tracker peer!
    for dk in dropped {
        table.remove(dk);
    }
    assert_eq!(table.len(), 1);

    let lim = ConnectionLimiter::new(2, 1);
    let ho1 = lim.try_acquire_half_open();
    assert!(ho1.is_some());
    assert!(lim.try_acquire_half_open().is_none());
    drop(ho1);
    assert!(lim.try_acquire_half_open().is_some());

    let c1 = lim.try_acquire_connection();
    let c2 = lim.try_acquire_connection();
    assert!(c1.is_some() && c2.is_some());
    assert!(lim.try_acquire_connection().is_none());
    drop(c1);
    assert!(lim.try_acquire_connection().is_some());
}

#[test]
fn choker_algorithms_optimistic_antisnub_and_super_seeding() {
    let cfg = ChokeConfig {
        download_algorithm: DownloadChokeAlgorithm::FixedSlots,
        seed_algorithm: SeedChokeAlgorithm::FastestUpload,
        unchoke_slots: 2,
        unchoke_interval_ms: 10_000,
        optimistic_interval_ms: 30_000,
        snub_timeout_ms: 60_000,
        rate_slot_threshold_bps: 16 * 1024,
    };
    let mut engine = ChokeEngine::new(cfg);

    let peers = vec![
        PeerChokeInput {
            peer_id: 1,
            am_choking: true,
            peer_interested: true,
            download_rate_bps: 100_000,
            upload_rate_bps: 0,
            last_block_received_ms: Some(90_000),
            has_pending_request_since_ms: Some(95_000),
            peer_progress: 0.2,
            is_seed: false,
        },
        PeerChokeInput {
            peer_id: 2,
            am_choking: true,
            peer_interested: true,
            download_rate_bps: 500_000,
            upload_rate_bps: 0,
            last_block_received_ms: None,
            has_pending_request_since_ms: Some(1_000),
            peer_progress: 0.3,
            is_seed: false,
        },
        PeerChokeInput {
            peer_id: 3,
            am_choking: true,
            peer_interested: true,
            download_rate_bps: 10_000,
            upload_rate_bps: 0,
            last_block_received_ms: Some(98_000),
            has_pending_request_since_ms: Some(98_000),
            peer_progress: 0.1,
            is_seed: false,
        },
    ];
    let dec = engine.evaluate(&peers, false, 100_000);
    assert!(dec.iter().any(|d| d.peer_id == 1 && !d.am_choking));
    let first_opt = engine.optimistic_peer();
    assert!(first_opt.is_some());

    let updated_peers: Vec<PeerChokeInput> = peers
        .iter()
        .map(|p| {
            let unchoked = p.peer_id == 1 || first_opt == Some(p.peer_id);
            PeerChokeInput {
                am_choking: !unchoked,
                ..*p
            }
        })
        .collect();
    let _ = engine.evaluate(&updated_peers, false, 130_000);
    assert!(engine.optimistic_peer().is_some());

    let mut seed_fast = ChokeEngine::new(ChokeConfig {
        download_algorithm: DownloadChokeAlgorithm::RateBased {
            target_upload_bps: 64 * 1024,
            min_slots: 1,
            max_slots: 4,
        },
        seed_algorithm: SeedChokeAlgorithm::FastestUpload,
        unchoke_slots: 2,
        ..ChokeConfig::default()
    });
    let seed_peers = vec![
        PeerChokeInput {
            peer_id: 10,
            am_choking: true,
            peer_interested: true,
            download_rate_bps: 0,
            upload_rate_bps: 50_000,
            last_block_received_ms: None,
            has_pending_request_since_ms: None,
            peer_progress: 0.9,
            is_seed: false,
        },
        PeerChokeInput {
            peer_id: 11,
            am_choking: true,
            peer_interested: true,
            download_rate_bps: 0,
            upload_rate_bps: 200_000,
            last_block_received_ms: None,
            has_pending_request_since_ms: None,
            peer_progress: 0.1,
            is_seed: false,
        },
    ];
    let s_dec = seed_fast.evaluate(&seed_peers, true, 20_000);
    assert!(s_dec.iter().any(|d| d.peer_id == 11 && !d.am_choking));

    let mut anti_leech = ChokeEngine::new(ChokeConfig {
        seed_algorithm: SeedChokeAlgorithm::AntiLeech,
        unchoke_slots: 1,
        ..ChokeConfig::default()
    });
    let al_dec = anti_leech.evaluate(&seed_peers, true, 20_000);
    assert!(al_dec.iter().any(|d| d.peer_id == 11 && !d.am_choking));

    let mut ss = SuperSeedState::new(4);
    ss.on_peer_bitfield(1, |_| false);
    ss.on_peer_bitfield(2, |_| false);

    let p_for_1 = ss.assign_initial_piece(1, |_| false);
    assert!(p_for_1.is_some());
    assert_eq!(ss.offered_piece_for(1), p_for_1);
    assert_eq!(ss.assign_initial_piece(1, |_| false), None);

    if let Some(p) = p_for_1 {
        let reveals = ss.on_peer_have(2, p, &|_, _| false);
        assert!(reveals.iter().any(|&(peer, _)| peer == 1));
        assert_ne!(ss.offered_piece_for(1), Some(p));
    }
}

#[test]
fn queue_slow_hysteresis_scarcity_and_share_limits() {
    let tid_a = TorrentId(1);
    let tid_b = TorrentId(2);
    let tid_c = TorrentId(3);

    let cfg = QueueConfig {
        max_active_downloads: 1,
        max_active_seeds: 1,
        max_active_checking: 1,
        slow_download_threshold_bps: 2048,
        slow_upload_threshold_bps: 1024,
        slow_grace_ms: 60_000,
        low_seed_priority_boost: true,
    };
    let mut qm = QueueManager::new(cfg, None);

    let snap_a_slow = QueuedTorrentSnapshot {
        id: tid_a,
        kind: TorrentQueueKind::Downloading,
        queue_position: 0,
        force_start: false,
        download_rate_bps: 0,
        upload_rate_bps: 0,
        swarm_seeds: 5,
        uploaded_bytes: 0,
        downloaded_bytes: 1_000,
        total_size_bytes: 100_000,
        seeding_elapsed_ms: 0,
        inactive_seeding_elapsed_ms: 0,
        share_limit: None,
    };
    let snap_b_ready = QueuedTorrentSnapshot {
        id: tid_b,
        kind: TorrentQueueKind::Downloading,
        queue_position: 1,
        swarm_seeds: 5,
        download_rate_bps: 50_000,
        ..snap_a_slow.clone()
    };

    let res0 = qm.evaluate(&[snap_a_slow.clone(), snap_b_ready.clone()], 0);
    assert!(res0.active_downloads.contains(&tid_a));
    assert!(!res0.slow_inactive.contains(&tid_a));

    let res59 = qm.evaluate(&[snap_a_slow.clone(), snap_b_ready.clone()], 59_999);
    assert!(res59.active_downloads.contains(&tid_a));
    assert!(!res59.active_downloads.contains(&tid_b));

    let res60 = qm.evaluate(&[snap_a_slow.clone(), snap_b_ready.clone()], 60_000);
    assert!(res60.slow_inactive.contains(&tid_a));
    assert!(res60.active_downloads.contains(&tid_b));

    let snap_a_fast = QueuedTorrentSnapshot {
        download_rate_bps: 50_000,
        ..snap_a_slow
    };
    let res61 = qm.evaluate(&[snap_a_fast, snap_b_ready], 61_000);
    assert!(!res61.slow_inactive.contains(&tid_a));
    assert!(res61.active_downloads.contains(&tid_a));

    let seed_high = QueuedTorrentSnapshot {
        id: tid_a,
        kind: TorrentQueueKind::Seeding,
        queue_position: 0,
        force_start: false,
        download_rate_bps: 0,
        upload_rate_bps: 50_000,
        swarm_seeds: 20,
        uploaded_bytes: 0,
        downloaded_bytes: 100_000,
        total_size_bytes: 100_000,
        seeding_elapsed_ms: 0,
        inactive_seeding_elapsed_ms: 0,
        share_limit: None,
    };
    let seed_scarce = QueuedTorrentSnapshot {
        id: tid_c,
        queue_position: 5,
        swarm_seeds: 1,
        ..seed_high.clone()
    };
    let res_seed = qm.evaluate(&[seed_high, seed_scarce], 70_000);
    assert!(res_seed.active_seeds.contains(&tid_c));

    let any_limit = ShareLimitPolicy {
        max_ratio: Some(2.0),
        max_seeding_time_ms: Some(120_000),
        max_inactive_seeding_time_ms: None,
        mode: ShareLimitMode::MatchAny,
        action: ShareLimitAction::Pause,
    };
    assert!(any_limit.is_satisfied(200_000, 100_000, 100_000, 5_000, 0));
    assert!(!any_limit.is_satisfied(100_000, 100_000, 100_000, 5_000, 0));

    let all_limit = ShareLimitPolicy {
        mode: ShareLimitMode::MatchAll,
        action: ShareLimitAction::Remove,
        ..any_limit
    };
    assert!(!all_limit.is_satisfied(200_000, 100_000, 100_000, 5_000, 0));
    assert!(all_limit.is_satisfied(200_000, 100_000, 100_000, 120_000, 0));
}

async fn write_exact(s: &mut dyn TransportStream, mut data: &[u8]) -> Result<(), NetError> {
    while !data.is_empty() {
        let n = s.write(data).await?;
        if n == 0 {
            return Err(NetError::InvalidEndpoint("EOF during write".to_owned()));
        }
        data = data.get(n..).unwrap_or(&[]);
    }
    Ok(())
}

#[tokio::test]
async fn webseed_bep19_ssrf_idna_redirects_and_bep47_pad() {
    let harness = SimNetHarness::new(0x5EED_BEEF);
    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let cdn_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let redir_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35));
    harness.add_interface("client0", vec![client_ip]);
    harness.add_interface("cdn0", vec![cdn_ip]);
    harness.add_interface("redir0", vec![redir_ip]);
    harness.add_dns_record("cdn.example.org", vec![cdn_ip]);
    harness.add_dns_record("edge.example.com", vec![redir_ip]);
    harness.add_dns_record(
        "local-rebind.example",
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );

    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let client_t = Arc::new(harness.transport(clearnet.clone(), "client0", empty_tls()));
    let cdn_t = harness.transport(clearnet.clone(), "cdn0", empty_tls());
    let redir_t = harness.transport(clearnet, "redir0", empty_tls());

    let base_url = "http://cdn.example.org:8080/dl/";
    let (meta, file_data) = build_v1_torrent_with_pad(
        "ws_bundle",
        32 * 1024,
        &[
            ("a.bin", false, 101, 20 * 1024),
            (".pad/12288", true, 0, 12 * 1024),
            ("b.bin", false, 202, 32 * 1024),
        ],
        &[base_url],
    );
    let a_bytes = Arc::new(file_data.first().cloned().unwrap_or_default());
    let b_bytes = Arc::new(file_data.get(2).cloned().unwrap_or_default());
    let http_hits = Arc::new(AtomicUsize::new(0));
    let seen_auth_on_edge = Arc::new(AtomicUsize::new(0));

    let mut cdn_listener = cdn_t
        .listen_tcp(8080)
        .await
        .unwrap_or_else(|e| panic!("cdn listen failed: {e}"));
    let a_srv = Arc::clone(&a_bytes);
    let b_srv = Arc::clone(&b_bytes);
    let hits_srv = Arc::clone(&http_hits);
    let cdn_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = cdn_listener.accept().await else {
                break;
            };
            let a_c = Arc::clone(&a_srv);
            let b_c = Arc::clone(&b_srv);
            let h_c = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut req_buf = vec![0_u8; 4096];
                let Ok(n) = s.read(&mut req_buf).await else {
                    return;
                };
                h_c.fetch_add(1, Ordering::Relaxed);
                let txt = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[]));
                let first_line = txt.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("");
                if path.contains("redirect-private") {
                    let resp = b"HTTP/1.1 302 Found\r\nLocation: http://192.168.1.1/secret\r\nContent-Length: 0\r\n\r\n";
                    let _ = write_exact(&mut *s, resp).await;
                    let _ = s.shutdown().await;
                    return;
                }
                if path.contains("redirect-edge") {
                    let resp = b"HTTP/1.1 302 Found\r\nLocation: http://edge.example.com:8081/final\r\nContent-Length: 0\r\n\r\n";
                    let _ = write_exact(&mut *s, resp).await;
                    let _ = s.shutdown().await;
                    return;
                }
                let src_data: &[u8] = if path.contains("a.bin") {
                    &a_c
                } else if path.contains("b.bin") {
                    &b_c
                } else {
                    let _ = write_exact(
                        &mut *s,
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
                    return;
                };
                let (mut start, mut end_inc) = (0_usize, src_data.len().saturating_sub(1));
                for line in txt.lines() {
                    if let Some(rest) = line
                        .strip_prefix("Range: bytes=")
                        .or_else(|| line.strip_prefix("range: bytes="))
                        && let Some((s_str, e_str)) = rest.trim().split_once('-')
                    {
                        start = s_str.parse::<usize>().unwrap_or(0);
                        end_inc = e_str
                            .parse::<usize>()
                            .unwrap_or(end_inc)
                            .min(src_data.len().saturating_sub(1));
                    }
                }
                let slice = src_data.get(start..=end_inc).unwrap_or(&[]);
                let hdr = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end_inc}/{}\r\nContent-Length: {}\r\n\r\n",
                    src_data.len(),
                    slice.len()
                );
                let _ = write_exact(&mut *s, hdr.as_bytes()).await;
                let _ = write_exact(&mut *s, slice).await;
                let _ = s.shutdown().await;
            });
        }
    });

    let mut edge_listener = redir_t
        .listen_tcp(8081)
        .await
        .unwrap_or_else(|e| panic!("edge listen failed: {e}"));
    let edge_auth_c = Arc::clone(&seen_auth_on_edge);
    let b_edge = Arc::clone(&b_bytes);
    let edge_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = edge_listener.accept().await {
            let ea = Arc::clone(&edge_auth_c);
            let bd = Arc::clone(&b_edge);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                if let Ok(n) = s.read(&mut buf).await {
                    let txt =
                        String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_ascii_lowercase();
                    if txt.contains("authorization:") {
                        ea.fetch_add(1, Ordering::Relaxed);
                    }
                    let part = bd.get(..16).unwrap_or(&[]);
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-15/{}\r\nContent-Length: 16\r\n\r\n",
                        bd.len()
                    );
                    let _ = write_exact(&mut *s, hdr.as_bytes()).await;
                    let _ = write_exact(&mut *s, part).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let strict_ws = WebSeedClient::new(
        Arc::clone(&client_t) as Arc<dyn bt_net::NetTransport>,
        empty_tls(),
        PrivacyPolicy::default(),
        WebSeedConfig::default(),
    );
    // Strict default WebSeed policy rejects plaintext http:// and cross-origin redirects.
    assert!(strict_ws.fetch_piece(base_url, &meta, 0).await.is_err());

    let ws = strict_ws
        .with_allow_insecure_http(true)
        .with_allow_cross_origin_redirects(true);

    assert!(WebSeedClient::resolve_file_url(base_url, &meta, 0).is_some());
    assert!(WebSeedClient::resolve_file_url(base_url, &meta, 1).is_none());

    let p0 = ws
        .fetch_piece(base_url, &meta, 0)
        .await
        .unwrap_or_else(|e| panic!("webseed piece 0 failed: {e}"));
    assert_eq!(p0.len(), 32 * 1024);
    assert_eq!(p0.get(..20 * 1024), Some(a_bytes.as_slice()));
    assert_eq!(p0.get(20 * 1024..), Some(vec![0_u8; 12 * 1024].as_slice()));
    let d0: [u8; 20] = Sha1::digest(&p0).into();
    assert_eq!(Some(&d0), meta.v1_piece_hashes.first());

    let p1 = ws
        .fetch_piece(base_url, &meta, 1)
        .await
        .unwrap_or_else(|e| panic!("webseed piece 1 failed: {e}"));
    assert_eq!(p1, *b_bytes);
    assert_eq!(http_hits.load(Ordering::Relaxed), 2);

    assert!(
        ws.fetch_range("http://127.0.0.1:8080/a.bin", 0, 16, 16, false)
            .await
            .is_err()
    );
    assert!(
        ws.fetch_range("http://10.0.0.1:8080/a.bin", 0, 16, 16, false)
            .await
            .is_err()
    );
    assert!(
        ws.fetch_range("http://169.254.169.254/latest", 0, 16, 16, false)
            .await
            .is_err()
    );
    assert!(
        ws.fetch_range("http://[::1]:8080/a.bin", 0, 16, 16, false)
            .await
            .is_err()
    );
    assert!(
        ws.fetch_range("http://xn--e1afmkfd.xn--p1ai/a.bin", 0, 16, 16, false)
            .await
            .is_err()
    );
    assert!(
        ws.fetch_range("http://local-rebind.example/a.bin", 0, 16, 16, false)
            .await
            .is_err()
    );
    assert!(
        ws.fetch_range(
            "http://cdn.example.org:8080/redirect-private",
            0,
            16,
            16,
            false
        )
        .await
        .is_err()
    );
    let cross_ok = ws
        .fetch_range(
            "http://user:secret@cdn.example.org:8080/redirect-edge",
            0,
            16,
            b_bytes.len() as u64,
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("cross-origin redirect failed: {e}"));
    assert_eq!(cross_ok.as_slice(), b_bytes.get(..16).unwrap_or(&[]));
    assert_eq!(seen_auth_on_edge.load(Ordering::Relaxed), 0);

    cdn_task.abort();
    edge_task.abort();
}

#[tokio::test]
async fn webseed_strict_defaults_content_range_magnet_overlay_and_timeout() {
    let harness = SimNetHarness::new(0xAA88_0029);
    let srv_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 40));
    let cli_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 41));
    harness.add_interface("ws-srv", vec![srv_ip]);
    harness.add_interface("ws-cli", vec![cli_ip]);
    harness.add_dns_record("ws.example.org", vec![srv_ip]);

    let (meta, _) = build_v1_torrent_with_pad(
        "strict-ws.bin",
        16 * 1024,
        &[("strict-ws.bin", false, 42, 16 * 1024)],
        &["https://ws.example.org:8080/ok"],
    );

    let srv_t = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "ws-srv",
        empty_tls(),
    ));
    let mut listener = srv_t
        .listen_tcp(8080)
        .await
        .unwrap_or_else(|e| panic!("listen: {e}"));

    let seen_accept_identity = Arc::new(AtomicUsize::new(0));
    let seen_id_c = Arc::clone(&seen_accept_identity);
    let srv_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let sc = Arc::clone(&seen_id_c);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                if req
                    .to_ascii_lowercase()
                    .contains("accept-encoding: identity")
                {
                    sc.fetch_add(1, Ordering::Relaxed);
                }
                if req.contains("/bad-cr") {
                    let resp = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 1-16/16384\r\nContent-Length: 16\r\nConnection: close\r\n\r\n0123456789abcdef";
                    let _ = write_exact(&mut *s, resp.as_bytes()).await;
                } else if req.contains("/missing-cr") {
                    let resp = "HTTP/1.1 206 Partial Content\r\nContent-Length: 16\r\nConnection: close\r\n\r\n0123456789abcdef";
                    let _ = write_exact(&mut *s, resp.as_bytes()).await;
                } else if req.contains("/redir-cross") {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: http://other.example.org:8080/ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = write_exact(&mut *s, resp.as_bytes()).await;
                } else if req.contains("/stall") {
                    // Never send response so timeout fires.
                    std::future::pending::<()>().await;
                } else {
                    let resp = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-15/16384\r\nContent-Length: 16\r\nConnection: close\r\n\r\n0123456789abcdef";
                    let _ = write_exact(&mut *s, resp.as_bytes()).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let cli_t = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "ws-cli",
        empty_tls(),
    ));

    // 1. Default WebSeedClient rejects plaintext http://, magnet origin, and I2P overlay.
    let strict_ws = WebSeedClient::new(
        Arc::clone(&cli_t) as Arc<dyn NetTransport>,
        empty_tls(),
        PrivacyPolicy::default(),
        WebSeedConfig::default(),
    );
    assert!(
        strict_ws
            .fetch_range("http://ws.example.org:8080/ok", 0, 16, 16384, false)
            .await
            .is_err()
    );
    assert!(
        strict_ws
            .fetch_piece_for_origin("https://ws.example.org:8080/ok", &meta, 0, true)
            .await
            .is_err()
    );

    let i2p_t = Arc::new(harness.transport(
        CompartmentPolicy::I2pSam {
            sam_endpoint: SocketAddr::from(([127, 0, 0, 1], 7656)),
        },
        "ws-cli",
        empty_tls(),
    ));
    let i2p_ws = WebSeedClient::new(
        i2p_t,
        empty_tls(),
        PrivacyPolicy::default(),
        WebSeedConfig::default(),
    );
    assert!(
        i2p_ws
            .fetch_piece("https://example.i2p/ok", &meta, 0)
            .await
            .is_err()
    );

    // 2. With HTTP opted-in (for sim HTTP test), still blocks cross-origin redirects,
    // mismatched/missing 206 Content-Range, and enforces bounded timeout + Accept-Encoding: identity.
    let http_ws = strict_ws.with_allow_insecure_http(true).with_timeout_ms(50);
    assert!(
        http_ws
            .fetch_range(
                "http://ws.example.org:8080/redir-cross",
                0,
                16,
                16384,
                false
            )
            .await
            .is_err()
    );
    assert!(
        http_ws
            .fetch_range("http://ws.example.org:8080/bad-cr", 0, 16, 16384, false)
            .await
            .is_err()
    );
    assert!(
        http_ws
            .fetch_range("http://ws.example.org:8080/missing-cr", 0, 16, 16384, false)
            .await
            .is_err()
    );
    assert!(matches!(
        http_ws
            .fetch_range("http://ws.example.org:8080/stall", 0, 16, 16384, false)
            .await,
        Err(bt_core::CoreError::Net(NetError::TimedOut))
    ));
    let ok = http_ws
        .fetch_range("http://ws.example.org:8080/ok", 0, 16, 16384, false)
        .await
        .unwrap_or_else(|e| panic!("exact 206 Content-Range must succeed: {e}"));
    assert_eq!(ok, b"0123456789abcdef");
    assert!(seen_accept_identity.load(Ordering::Relaxed) >= 1);

    srv_task.abort();
}

#[tokio::test]
async fn holepunch_bep55_and_clearnet_nat_lsd_isolation() {
    let mut rng = SimRng::from_seed(0xAA77_15D0);
    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let vpn = CompartmentPolicy::VpnInterface {
        if_name: "tun0".to_owned(),
        address_family: AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let proxy = CompartmentPolicy::Proxy {
        kind: ProxyKind::Socks5,
        host: "127.0.0.1".to_owned(),
        port: 1080,
        auth: None,
        proxy_hostnames: true,
        udp_mode: ProxyUdpMode::Socks5UdpAssociate,
        bind_interface: None,
    };

    let mut hp = HolepunchManager::new(true, false);
    assert!(hp.is_allowed(&clearnet, false));
    assert!(!hp.is_allowed(&clearnet, true));
    assert!(!hp.is_allowed(&vpn, false));
    assert!(!hp.is_allowed(&proxy, false));

    let target_pub = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 50)), 51413);
    let target_priv = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 51413);
    let relay_ep = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 99)), 6881);

    let acts_ok = hp.on_message(
        &clearnet,
        false,
        (5, relay_ep),
        HolepunchMsg {
            msg_type: HolepunchMsgType::Connect,
            addr: target_pub.ip(),
            port: target_pub.port(),
            error_code: 0,
        },
        |_| None,
        1_000,
    );
    assert_eq!(
        acts_ok,
        vec![HolepunchAction::DialUtp { target: target_pub }]
    );

    let acts_bogon = hp.on_message(
        &clearnet,
        false,
        (5, relay_ep),
        HolepunchMsg {
            msg_type: HolepunchMsgType::Connect,
            addr: target_priv.ip(),
            port: target_priv.port(),
            error_code: 0,
        },
        |_| None,
        1_100,
    );
    assert!(acts_bogon.is_empty());

    let acts_rel = hp.on_message(
        &clearnet,
        false,
        (5, relay_ep),
        HolepunchMsg {
            msg_type: HolepunchMsgType::Rendezvous,
            addr: target_pub.ip(),
            port: target_pub.port(),
            error_code: 0,
        },
        |addr| (addr == target_pub).then_some((9, true)),
        1_200,
    );
    assert_eq!(acts_rel.len(), 2);
    assert!(
        acts_rel
            .iter()
            .any(|a| matches!(a, HolepunchAction::SendToPeer { peer_key: 5, .. }))
    );
    assert!(
        acts_rel
            .iter()
            .any(|a| matches!(a, HolepunchAction::SendToPeer { peer_key: 9, .. }))
    );

    let mut hp_stealth = HolepunchManager::new(true, true);
    assert!(!hp_stealth.is_allowed(&clearnet, false));
    assert!(
        hp_stealth
            .on_message(
                &clearnet,
                false,
                (5, relay_ep),
                HolepunchMsg {
                    msg_type: HolepunchMsgType::Connect,
                    addr: target_pub.ip(),
                    port: target_pub.port(),
                    error_code: 0,
                },
                |_| None,
                1_300,
            )
            .is_empty()
    );

    let gw_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    assert!(
        validate_upnp_gateway_url("http://192.168.1.1:5000/ctl/WANIPConn", None, gw_ip).is_ok()
    );
    assert!(validate_upnp_gateway_url("http://8.8.8.8:80/evil", None, gw_ip).is_err());
    assert!(validate_upnp_gateway_url("http://router.local:5000/ctl", None, gw_ip).is_err());

    let harness = SimNetHarness::new(0x9A70_9A70);
    let host_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    harness.add_interface("lan0", vec![host_ip]);
    harness.add_interface("gw0", vec![gw_ip]);
    harness.add_interface("tun0", vec![IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2))]);

    let host_t = Arc::new(harness.transport(clearnet.clone(), "lan0", empty_tls()));
    let gw_t = harness.transport(clearnet.clone(), "gw0", empty_tls());
    let vpn_t = Arc::new(harness.transport(vpn.clone(), "tun0", empty_tls()));

    let gw_sock = gw_t
        .bind_udp(NATPMP_PCP_PORT)
        .await
        .unwrap_or_else(|e| panic!("gateway bind failed: {e}"));
    let pcp_task = tokio::spawn(async move {
        let mut buf = [0_u8; 128];
        for _ in 0..2 {
            if let Ok((n, src)) = gw_sock.recv_from(&mut buf).await
                && n >= 60
            {
                let mut resp = [0_u8; 60];
                let copy_len = 60.min(n);
                if let (Some(dst), Some(src_s)) = (resp.get_mut(..copy_len), buf.get(..copy_len)) {
                    dst.copy_from_slice(src_s);
                }
                if let Some(op) = resp.get_mut(1) {
                    *op |= 0x80;
                }
                if let Some(rc) = resp.get_mut(3) {
                    *rc = 0;
                }
                let ext_v6 = Ipv4Addr::new(203, 0, 113, 77).to_ipv6_mapped().octets();
                if let Some(ext_dst) = resp.get_mut(44..60) {
                    ext_dst.copy_from_slice(&ext_v6);
                }
                let _ = gw_sock
                    .send_to(&resp, &bt_net::TargetEndpoint::SocketAddr(src))
                    .await;
            }
        }
    });

    let mapper_ok = NatMapper::new(host_t, true, false, Some(gw_ip), host_ip);
    let mapped = mapper_ok
        .map_tcp_and_udp(51413, 3600, &mut rng)
        .await
        .unwrap_or_else(|e| panic!("Clearnet PCP map failed: {e}"));
    assert_eq!(mapped.len(), 2);
    assert!(mapped.iter().all(|m| m.backend == NatBackendKind::Pcp));
    assert!(mapped.iter().any(|m| m.protocol == NatProtocol::Tcp));
    assert!(mapped.iter().any(|m| m.protocol == NatProtocol::Udp));

    let bad_pcp = [0_u8; 60];
    assert!(decode_pcp_map_response(&bad_pcp, &[1_u8; 12], NatProtocol::Tcp).is_err());

    let mapper_vpn = NatMapper::new(vpn_t, true, false, Some(gw_ip), host_ip);
    assert!(
        mapper_vpn
            .map_tcp_and_udp(51413, 3600, &mut rng)
            .await
            .is_err()
    );
    pcp_task.abort();

    let mut lsd = LsdService::new(true, &mut rng);
    let ih = InfoHashV1([0xCD_u8; 20]);
    let pkt = lsd
        .build_announce_packet(&clearnet, false, 51413, ih, 1_000)
        .unwrap_or_else(|e| panic!("LSD build failed: {e}"));
    assert!(pkt.is_some());
    assert!(matches!(
        lsd.build_announce_packet(&clearnet, true, 51413, ih, 400_000),
        Ok(None)
    ));
    assert!(
        lsd.build_announce_packet(&vpn, false, 51413, ih, 400_000)
            .is_err()
    );

    if let Some(raw) = pkt {
        assert!(
            lsd.parse_announce_packet(&clearnet, &raw, |_| false)
                .is_none()
        );
        let remote_lsd = LsdService::new(true, &mut SimRng::from_seed(999));
        let parsed = remote_lsd.parse_announce_packet(&clearnet, &raw, |_| false);
        assert!(parsed.is_some());
        assert!(
            remote_lsd
                .parse_announce_packet(&clearnet, &raw, |_| true)
                .is_none()
        );
    }
}

#[test]
fn streaming_container_headers_and_ewma_speculative_takeover() {
    let mut rng = SimRng::from_seed(0xE11A_1010);
    let piece_len = 32 * 1024_u32; // 32 KiB
    // File 0: 1 MiB (pieces 0..=31), File 1: 4 KiB tiny file starting mid-torrent, File 2: pad
    let files = vec![
        FileLayoutEntry {
            rel_path: "movie.mkv".to_owned(),
            len: 1024 * 1024,
            is_pad: false,
            priority: 4,
        },
        FileLayoutEntry {
            rel_path: "tiny_sidecar.srt".to_owned(),
            len: 4096,
            is_pad: false,
            priority: 4,
        },
        FileLayoutEntry {
            rel_path: ".pad/pad0".to_owned(),
            len: 28 * 1024,
            is_pad: true,
            priority: 0,
        },
    ];
    let total_size: u64 = 1024 * 1024 + 4096 + 28 * 1024;
    let num_pieces = usize::try_from(total_size.div_ceil(u64::from(piece_len))).unwrap_or(0);
    let expectations = vec![[0_u8; 20]; num_pieces];
    let storage =
        TorrentStorageLayout::new_v1(TorrentId(77), "/stream", piece_len, files, expectations)
            .unwrap_or_else(|e| panic!("layout failed: {e}"));

    // 64 KiB header window: movie.mkv covers head pieces 0..=1 and tail pieces 30..=31;
    // tiny_sidecar.srt (4 KiB at 1 MiB) stays clamped at piece 32 via max(start_offset);
    // .pad is excluded!
    let headers = compute_container_header_pieces(&storage, 64 * 1024);
    assert_eq!(headers, vec![0, 1, 30, 31, 32]);
    const { assert!(DEFAULT_CONTAINER_HEADER_BYTES == 256 * 1024) };

    // Check unmap helper sets lifetime_secs = 0
    let unmap_pkt = encode_pcp_unmap_request(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        [0x55; 12],
        NatProtocol::Tcp,
        51413,
    );
    assert_eq!(unmap_pkt.get(4..8), Some([0_u8; 4].as_slice()));

    // Verify EWMA speculative takeover (`avg + 0.5 * dev`) ahead of preempt_window_ms:
    let mut picker = PiecePicker::new(
        u64::from(piece_len).saturating_mul(16),
        piece_len,
        PickerConfig::default(),
    )
    .unwrap_or_else(|e| panic!("picker init failed: {e}"));
    picker.inc_refcount_all();
    // Feed consistent 80..120 ms block samples => avg ~ 100 ms, dev ~ 20 ms => threshold ~ 110 ms
    for s in [100_u64, 120, 80, 100, 110, 90, 100, 100] {
        picker.record_block_completion_ms(s);
    }
    let threshold = picker
        .stall_threshold_ms()
        .unwrap_or_else(|| panic!("missing stall threshold"));
    assert!(
        (95..=140).contains(&threshold),
        "unexpected threshold {threshold}"
    );
    assert!(picker.set_piece_deadline(3, 20_000).is_ok());

    let has_all = |_: u32| true;
    // Slow/first peer requests both blocks of piece 3 at t=1_000 (far from deadline 20_000!)
    let first = picker.pick_pieces(
        &PickPeerContext {
            peer_id: 1,
            has_piece: &has_all,
            on_parole: false,
            prefer_contiguous_blocks: 0,
            align_expanded_pieces: false,
            is_reverse: false,
            allow_endgame: false,
            now_ms: 1_000,
            preempt_window_ms: 500,
            peer_ewma_block_ms: Some(100),
            suggested_pieces: &[],
        },
        2,
        &mut rng,
    );
    assert_eq!(first.len(), 2);

    // At t=1_050 (elapsed 50 ms < threshold), fast peer must NOT speculatively duplicate piece 3
    let too_early = picker.pick_pieces(
        &PickPeerContext {
            peer_id: 2,
            has_piece: &has_all,
            on_parole: false,
            prefer_contiguous_blocks: 0,
            align_expanded_pieces: false,
            is_reverse: false,
            allow_endgame: false,
            now_ms: 1_050,
            preempt_window_ms: 500,
            peer_ewma_block_ms: Some(30),
            suggested_pieces: &[],
        },
        1,
        &mut rng,
    );
    assert!(
        too_early.iter().all(|b| b.piece != 3),
        "must not duplicate before avg + 0.5*dev threshold"
    );

    // At t=1_250 (elapsed 250 ms >= threshold): slow peer (ewma=500) must NOT take over piece 3,
    // while fast peer (ewma=30 <= threshold) immediately speculatively takes over a pending block of piece 3!
    let slow_peer = picker.pick_pieces(
        &PickPeerContext {
            peer_id: 3,
            has_piece: &has_all,
            on_parole: false,
            prefer_contiguous_blocks: 0,
            align_expanded_pieces: false,
            is_reverse: false,
            allow_endgame: false,
            now_ms: 1_250,
            preempt_window_ms: 500,
            peer_ewma_block_ms: Some(500),
            suggested_pieces: &[],
        },
        1,
        &mut rng,
    );
    assert!(slow_peer.iter().all(|b| b.piece != 3));

    let fast_takeover = picker.pick_pieces(
        &PickPeerContext {
            peer_id: 2,
            has_piece: &has_all,
            on_parole: false,
            prefer_contiguous_blocks: 0,
            align_expanded_pieces: false,
            is_reverse: false,
            allow_endgame: false,
            now_ms: 1_250,
            preempt_window_ms: 500,
            peer_ewma_block_ms: Some(30),
            suggested_pieces: &[],
        },
        1,
        &mut rng,
    );
    assert_eq!(fast_takeover.len(), 1);
    assert_eq!(fast_takeover.first().map(|b| b.piece), Some(3));
    assert!(fast_takeover.first().is_some_and(|b| b.is_endgame));
}

#[tokio::test]
async fn daybreak_webseed_proxy_remote_dns_fail_closed_unless_opted_in() {
    let harness = SimNetHarness::new(0x5017_C0DE);
    harness.add_interface("cli", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 2, 10))]);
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
        empty_tls(),
    ));

    let ws_default = WebSeedClient::new(
        Arc::clone(&proxy_tr) as Arc<dyn NetTransport>,
        empty_tls(),
        PrivacyPolicy::default(),
        WebSeedConfig::default(),
    );
    // Remote proxy DNS hostname blocked by default (allow_remote_proxy_dns_webseeds=false).
    let res_default = ws_default
        .fetch_url_bytes("http://cdn.example/payload.bin", 1024, false)
        .await;
    assert!(
        matches!(res_default, Err(bt_core::CoreError::Tracker(_))),
        "WebSeed remote proxy DNS must fail closed by default, got {res_default:?}"
    );

    // Opting in still blocks localhost/.local/.internal/.home.arpa/RFC1918/loopback SSRF targets!
    let ws_opt_in = WebSeedClient::new(
        proxy_tr,
        empty_tls(),
        PrivacyPolicy::default(),
        WebSeedConfig {
            allow_remote_proxy_dns_webseeds: true,
            ..WebSeedConfig::default()
        },
    );
    for ssrf_url in [
        "http://127.0.0.1/secret",
        "http://10.0.0.1/secret",
        "http://localhost/secret",
        "http://nas.local/secret",
        "http://metadata.google.internal/latest",
        "http://router.home.arpa/cfg",
        "http://intranet/admin",
    ] {
        let res = ws_opt_in.fetch_url_bytes(ssrf_url, 1024, false).await;
        assert!(
            matches!(res, Err(bt_core::CoreError::Tracker(_))),
            "opted-in WebSeed must still reject SSRF '{ssrf_url}', got {res:?}"
        );
    }
}

#[test]
fn m4_session_public_tracker_isolation_and_magnet_tr_deferral() {
    let blocklist = IpBlocklist::new();
    let ih = InfoHashV1([0x77_u8; 20]);
    let rng_seed_cfg = bt_core::SwarmInitConfig {
        global_public_trackers: vec!["http://203.0.113.55:8080/announce".to_owned()],
        ..Default::default()
    };

    // 1. Magnet WITH declared `tr=` MUST NOT attach session public trackers before metadata arrives.
    let magnet_with_tr = bt_metainfo::parse_magnet_uri(
        "magnet:?xt=urn:btih:7777777777777777777777777777777777777777&tr=http%3A%2F%2F198.51.100.20%3A8080%2Fannounce",
    )
    .unwrap_or_else(|e| panic!("magnet parse failed: {e}"));
    let (mut magnet_swarm, _) = bt_core::TorrentSwarm::from_magnet(
        bt_core::SwarmIdentity {
            id: TorrentId(11),
            generation: 1,
            local_peer_id: bt_metainfo::PeerId([0x11_u8; 20]),
            save_path: "/downloads".to_owned(),
        },
        magnet_with_tr,
        rng_seed_cfg.clone(),
        &blocklist,
        1_000,
    );
    let policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let dummy_cli = bt_tracker::CompartmentTrackerClient::new(
        Arc::new(SimNetHarness::new(1).transport(policy.clone(), "eth0", empty_tls())),
        empty_tls(),
        PrivacyPolicy::default(),
        Arc::new(bt_sim::SimClock::new()),
    );
    let has_public_slot_before_meta = magnet_swarm.tracker_state.as_mut().is_some_and(|ts| {
        ts.collect_due_announces(1_000, &policy, &dummy_cli, None)
            .iter()
            .any(|j| j.is_session_public_tracker)
    });
    assert!(
        !has_public_slot_before_meta,
        "magnet declaring tr= must NOT receive session public trackers prior to metadata resolution"
    );

    // 2. PeerTable tags SessionPublicTracker distinctly and enforces private=1 lockdown purge/drop.
    let mut pt = PeerTable::new(32);
    let tr_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)), 51413);
    let pub_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22)), 51413);
    assert!(
        pt.insert_or_get(tr_addr, PeerSource::Tracker, &blocklist)
            .is_some()
    );
    assert!(
        pt.insert_or_get(pub_addr, PeerSource::SessionPublicTracker, &blocklist)
            .is_some()
    );
    assert_eq!(pt.len(), 2);
    let _ = pt.enforce_private_lockdown();
    assert_eq!(
        pt.len(),
        1,
        "SessionPublicTracker peers must be purged on private=1 lockdown"
    );

    // 3. `TorrentSwarm::on_tracker_result` drops late SessionPublicTracker responses on private torrents.
    let priv_info = {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(16_384));
        info.insert(b"name".to_vec(), BencodeValue::Bytes(b"priv.bin".to_vec()));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xAA_u8; 20]));
        info.insert(b"private".to_vec(), BencodeValue::Int(1));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        root.insert(
            b"announce".to_vec(),
            BencodeValue::from_utf8("http://198.51.100.20:8080/announce"),
        );
        parse_torrent(&bt_bencode::encode_value(&BencodeValue::Dict(root)))
            .unwrap_or_else(|e| panic!("parse priv torrent failed: {e}"))
    };
    let (mut priv_swarm, _) = bt_core::TorrentSwarm::from_metainfo(
        bt_core::SwarmIdentity {
            id: TorrentId(12),
            generation: 1,
            local_peer_id: bt_metainfo::PeerId([0x11_u8; 20]),
            save_path: "/downloads".to_owned(),
        },
        priv_info,
        None,
        Vec::new(),
        rng_seed_cfg,
        &blocklist,
        2_000,
    )
    .unwrap_or_else(|e| panic!("from_metainfo failed: {e}"));
    assert!(priv_swarm.is_private);
    let late_pub_job = bt_tracker::ScheduledAnnounceJob {
        key: bt_tracker::TrackerSlotKey {
            tier_idx: 9,
            tracker_idx: 0,
            hash_slot: bt_tracker::HashSlot::V1,
            endpoint_id: 1,
        },
        slot_gen: 0,
        url: "http://203.0.113.55:8080/announce".to_owned(),
        is_session_public_tracker: true,
        endpoint: bt_tracker::ListenEndpoint::local(1, SocketAddr::from(([192, 168, 1, 2], 6881))),
        req: bt_tracker::AnnounceRequest {
            info_hash: ih,
            peer_id: bt_metainfo::PeerId([0x11_u8; 20]),
            port: 6881,
            uploaded: 0,
            downloaded: 0,
            left: 16_384,
            event: bt_tracker::TrackerEvent::Started,
            compact: true,
            numwant: 50,
            is_private: false,
        },
        tracker_id: None,
        session_key: 1,
    };
    let late_effects = priv_swarm.on_tracker_result(
        &late_pub_job,
        Ok(bt_tracker::AnnounceResponse {
            interval_secs: 600,
            min_interval_secs: None,
            tracker_id: None,
            complete: Some(1),
            incomplete: Some(0),
            peers: vec![SocketAddr::from(([203, 0, 113, 88], 51413))],
            warning_message: None,
            external_ip: None,
        }),
        &blocklist,
        2_500,
    );
    assert!(
        late_effects.is_empty(),
        "late SessionPublicTracker response for private torrent must be dropped cleanly"
    );
    assert!(priv_swarm.peer_table.is_empty());
}

#[tokio::test]
async fn webseed_http_pool_isolates_torrents_on_same_origin_and_clears() {
    let harness = SimNetHarness::new(0xC05E_5EED);
    let ws_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 120));
    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 2));
    harness.add_interface("cli0", vec![cli_ip]);
    harness.add_interface("cdn0", vec![ws_ip]);
    harness.add_dns_record("ws-pool.example.org", vec![ws_ip]);

    let policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let cli_tr = Arc::new(harness.transport(policy.clone(), "cli0", empty_tls()));
    let cdn_tr = harness.transport(policy, "cdn0", empty_tls());

    let piece_len = 16 * 1024_usize;
    let piece_len_u32 = 16 * 1024_u32;
    let payload_len_u64 = u64::from(piece_len_u32).saturating_mul(2);
    let (meta_a, data_a) = build_v1_torrent_with_pad(
        "bundle_a",
        piece_len_u32,
        &[("a.bin", false, 0xA1, payload_len_u64)],
        &["http://ws-pool.example.org:8080/dl/"],
    );
    let (meta_b, data_b) = build_v1_torrent_with_pad(
        "bundle_b",
        piece_len_u32,
        &[("b.bin", false, 0xB2, payload_len_u64)],
        &["http://ws-pool.example.org:8080/dl/"],
    );

    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let tcp_accepts_srv = Arc::clone(&tcp_accepts);
    let a_srv = Arc::new(data_a.first().cloned().unwrap_or_default());
    let b_srv = Arc::new(data_b.first().cloned().unwrap_or_default());
    let mut listener = cdn_tr
        .listen_tcp(8080)
        .await
        .unwrap_or_else(|e| panic!("cdn listen failed: {e}"));
    let srv_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tcp_accepts_srv.fetch_add(1, Ordering::Relaxed);
            let a_c = Arc::clone(&a_srv);
            let b_c = Arc::clone(&b_srv);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                loop {
                    let Ok(n) = s.read(&mut buf).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let txt = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let path = txt
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("");
                    let src = if path.contains("a.bin") { &a_c } else { &b_c };
                    let (mut start, mut end_inc) = (0_usize, src.len().saturating_sub(1));
                    for line in txt.lines() {
                        if let Some(rest) = line
                            .strip_prefix("Range: bytes=")
                            .or_else(|| line.strip_prefix("range: bytes="))
                            && let Some((s_str, e_str)) = rest.trim().split_once('-')
                        {
                            start = s_str.parse::<usize>().unwrap_or(0);
                            end_inc = e_str
                                .parse::<usize>()
                                .unwrap_or(end_inc)
                                .min(src.len().saturating_sub(1));
                        }
                    }
                    let slice = src.get(start..=end_inc).unwrap_or(&[]);
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end_inc}/{}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        src.len(),
                        slice.len()
                    );
                    let _ = write_exact(&mut *s, hdr.as_bytes()).await;
                    let _ = write_exact(&mut *s, slice).await;
                    let _ = s.flush().await;
                }
            });
        }
    });

    let ws = WebSeedClient::new(
        cli_tr as Arc<dyn bt_net::NetTransport>,
        empty_tls(),
        PrivacyPolicy::default(),
        WebSeedConfig::default(),
    )
    .with_allow_insecure_http(true);

    let p0_a = ws
        .fetch_piece("http://ws-pool.example.org:8080/dl/", &meta_a, 0)
        .await
        .unwrap_or_else(|e| panic!("fetch a p0: {e}"));
    let p1_a = ws
        .fetch_piece("http://ws-pool.example.org:8080/dl/", &meta_a, 1)
        .await
        .unwrap_or_else(|e| panic!("fetch a p1: {e}"));
    assert_eq!(p0_a.len(), piece_len);
    assert_eq!(p1_a.len(), piece_len);
    // Same torrent reuses its single keep-alive socket.
    assert_eq!(tcp_accepts.load(Ordering::Relaxed), 1);
    assert_eq!(ws.pool_idle_count(), 1);

    // Distinct torrent on the exact same origin MUST open a separate TCP connection.
    let p0_b = ws
        .fetch_piece("http://ws-pool.example.org:8080/dl/", &meta_b, 0)
        .await
        .unwrap_or_else(|e| panic!("fetch b p0: {e}"));
    assert_eq!(p0_b.len(), piece_len);
    assert_eq!(tcp_accepts.load(Ordering::Relaxed), 2);
    assert_eq!(ws.pool_idle_count(), 2);

    ws.clear_pool();
    assert_eq!(ws.pool_idle_count(), 0);
    let _ = ws
        .fetch_piece("http://ws-pool.example.org:8080/dl/", &meta_a, 0)
        .await
        .unwrap_or_else(|e| panic!("post-clear fetch a p0: {e}"));
    assert_eq!(tcp_accepts.load(Ordering::Relaxed), 3);

    srv_task.abort();
}
