//! Regression suite: BEP 52 hash recovery must not wedge a piece, and hash serving must
//! never hand out zero-filled `Hashes`.
//!
//! - a silent v2 peer is rotated away from after the per-request deadline (driven by the swarm
//!   tick) and the piece then completes through another peer
//! - a `HashReject` or a disconnect mid-request re-requests from another eligible peer
//! - with no eligible v2 peer, or once the retry budget is spent, the piece goes back to the
//!   picker; it is never marked verified without a matching hash
//! - identical outstanding requests are not put on the wire twice, and every emitted
//!   `HashRequest` is one the serving side's validator accepts
//! - a file whose piece layer is not stored answers `HashReject`; a single-piece file answers
//!   with its real root

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use super::common::{
    all_have_resume, build_v2_info_without_layers, clearnet_policy, empty_tls, spawn_node,
    write_exact,
};
use bt_core::layout::{
    Bep52HashQuery, build_bep52_hashes_proof, validate_bep52_hash_request,
    verify_bep52_hashes_proof,
};
use bt_core::peer_conn::{PeerTransportKind, PeerTxCmd};
use bt_core::peer_table::PeerKey;
use bt_core::swarm::{
    BEP52_HASH_PEER_EXCLUSION_MS, BEP52_HASH_RECOVERY_MAX_ATTEMPTS, BEP52_HASH_REQUEST_TIMEOUT_MS,
};
use bt_core::{
    OutboundTransportPreference, PeerId, SwarmEffect, SwarmEvent, SwarmIdentity, SwarmInitConfig,
    TorrentId, TorrentSwarm,
};
use bt_disk::VerifyResult;
use bt_metainfo::compute_piece_layer;
use bt_net::{CompartmentPolicy, NetTransport, SimNetHarness, TargetEndpoint, TransportStream};
use bt_wire::{
    IpBlocklist, PeerHandshake, PeerMessage, PeerWireCodec, PeerWireEvent, StandardWireCodec,
    WireConfig, WireRingBuffer,
};

const PIECE_LEN: u32 = 16_384;

type HashKey = ([u8; 32], u8, u32, u32, u8);

struct Fixture {
    swarm: TorrentSwarm,
    data: Vec<u8>,
    pieces_root: [u8; 32],
    layer: Vec<[u8; 32]>,
    file_len: u64,
    policy: CompartmentPolicy,
    /// Receivers kept alive so peer command channels stay open.
    rx: Vec<tokio::sync::mpsc::Receiver<PeerTxCmd>>,
}

/// A v2 torrent of `pieces` 16 KiB pieces whose metainfo carries no `piece layers`, so every
/// downloaded piece parks until its piece root arrives through BEP 52 `Hashes`.
fn fixture(pieces: usize) -> Fixture {
    let len = pieces.saturating_mul(16_384);
    let (metainfo, data, pieces_root) =
        build_v2_info_without_layers("recover.bin", PIECE_LEN, 0x5219, len);
    assert!(metainfo.piece_layers.is_empty());
    let layer = compute_piece_layer(&data, PIECE_LEN).unwrap_or_default();
    assert_eq!(layer.len(), pieces);
    let (swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(219),
            generation: 1,
            local_peer_id: PeerId([1_u8; 20]),
            save_path: "/sim/bep52-recovery".to_owned(),
        },
        metainfo,
        None,
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("swarm init failed: {e}"));
    Fixture {
        swarm,
        data,
        pieces_root,
        layer,
        file_len: u64::try_from(len).unwrap_or(0),
        policy: clearnet_policy(),
        rx: Vec::new(),
    }
}

impl Fixture {
    /// Connects an unchoking peer that has every piece.
    fn connect(&mut self, key: u64, v2: bool, now_ms: u64) -> Vec<SwarmEffect> {
        let pk = PeerKey(key);
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        self.rx.push(rx);
        let last = u8::try_from(key).unwrap_or(0);
        let _ = self.swarm.on_peer_connected(
            pk,
            SocketAddr::from(([198, 51, 100, last], 51_413)),
            PeerTransportKind::Tcp,
            false,
            tx,
            now_ms,
        );
        let hs = PeerHandshake::new(
            self.swarm.info_hashes.primary_v1_or_truncated(),
            PeerId([last.saturating_add(0x40); 20]),
        )
        .with_v2(v2);
        let mut events = vec![PeerWireEvent::HandshakeCompleted(hs)];
        let pieces = u32::try_from(self.layer.len()).unwrap_or(0);
        events.extend((0..pieces).map(PeerWireEvent::Have));
        events.push(PeerWireEvent::Unchoke);
        self.swarm
            .on_peer_events(pk, events, &self.policy, &IpBlocklist::new(), now_ms)
    }

    /// Delivers `piece` from `from`, completes its disk write and reports the disk verdict
    /// "no expected hash yet". Returns the effects of that verdict.
    fn deliver_unverifiable(&mut self, from: u64, piece: u32, now_ms: u64) -> Vec<SwarmEffect> {
        let start = usize::try_from(piece).unwrap_or(0).saturating_mul(16_384);
        let block = self
            .data
            .get(start..start.saturating_add(16_384))
            .unwrap_or(&[])
            .to_vec();
        let wrote = self.swarm.on_peer_events(
            PeerKey(from),
            vec![PeerWireEvent::Piece {
                index: piece,
                begin: 0,
                data: block,
            }],
            &self.policy,
            &IpBlocklist::new(),
            now_ms,
        );
        assert!(
            wrote.iter().any(
                |e| matches!(e, SwarmEffect::WriteBlockToDisk { piece: p, .. } if *p == piece)
            ),
            "peer {from} must have been asked for piece {piece}: {wrote:?}"
        );
        let verify = self
            .swarm
            .on_block_write_finished(piece, 0, PeerKey(from), true, now_ms);
        assert!(
            verify.iter().any(
                |e| matches!(e, SwarmEffect::VerifyPieceOnDisk { piece: p, .. } if *p == piece)
            )
        );
        self.swarm
            .on_piece_verified(piece, Ok(VerifyResult::MissingExpectedHash(piece)), now_ms)
    }

    fn tick(&mut self, now_ms: u64) -> Vec<SwarmEffect> {
        self.swarm.on_tick(now_ms, &self.policy, None, None)
    }

    /// Answers `key` from `from` with a correct proof built from the true piece layer.
    fn answer(&mut self, from: u64, key: HashKey, now_ms: u64) -> Vec<SwarmEffect> {
        let (pieces_root, base_layer, index, length, proof_layers) = key;
        let hashes = build_bep52_hashes_proof(
            self.file_len,
            PIECE_LEN,
            &self.layer,
            None,
            Bep52HashQuery {
                base_layer,
                index,
                length,
                proof_layers,
            },
        )
        .unwrap_or_else(|| panic!("a full piece layer must be able to serve {key:?}"));
        self.swarm.on_peer_events(
            PeerKey(from),
            vec![PeerWireEvent::Hashes {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
                hashes,
            }],
            &self.policy,
            &IpBlocklist::new(),
            now_ms,
        )
    }

    fn reject(&mut self, from: u64, key: HashKey, now_ms: u64) -> Vec<SwarmEffect> {
        let (pieces_root, base_layer, index, length, proof_layers) = key;
        self.swarm.on_peer_events(
            PeerKey(from),
            vec![PeerWireEvent::HashReject {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            }],
            &self.policy,
            &IpBlocklist::new(),
            now_ms,
        )
    }
}

fn hash_requests(effects: &[SwarmEffect]) -> Vec<(u64, HashKey)> {
    effects
        .iter()
        .filter_map(|eff| match eff {
            SwarmEffect::SendPeerCmd(
                pk,
                PeerTxCmd::SendMessage(PeerMessage::HashRequest {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                }),
            ) => Some((
                pk.0,
                (*pieces_root, *base_layer, *index, *length, *proof_layers),
            )),
            _ => None,
        })
        .collect()
}

fn single_hash_request(effects: &[SwarmEffect]) -> (u64, HashKey) {
    let reqs = hash_requests(effects);
    assert_eq!(
        reqs.len(),
        1,
        "expected exactly one HashRequest: {effects:?}"
    );
    reqs.first()
        .copied()
        .unwrap_or_else(|| panic!("no HashRequest"))
}

fn piece_failed(effects: &[SwarmEffect], piece: u32) -> bool {
    effects.iter().any(|e| {
        matches!(
            e,
            SwarmEffect::EmitEvent(SwarmEvent::PieceFailed { piece: p, .. }) if *p == piece
        )
    })
}

fn requests_piece(effects: &[SwarmEffect], piece: u32) -> bool {
    effects.iter().any(|e| {
        matches!(
            e,
            SwarmEffect::SendPeerCmd(_, PeerTxCmd::QueueRequest { index, .. }) if *index == piece
        )
    })
}

fn verify_pieces(effects: &[SwarmEffect]) -> Vec<u32> {
    effects
        .iter()
        .find_map(|eff| match eff {
            SwarmEffect::UpdateDiskV2PieceRoots { verify_pieces, .. } => {
                Some(verify_pieces.clone())
            }
            _ => None,
        })
        .unwrap_or_default()
}

#[test]
fn silent_v2_peer_is_rotated_after_the_deadline_and_the_piece_completes() {
    let mut fx = fixture(2);
    let _ = fx.connect(1, true, 1_050);
    let parked = fx.deliver_unverifiable(1, 0, 1_250);
    let (first_peer, key) = single_hash_request(&parked);
    assert_eq!(first_peer, 1, "the only v2 peer is asked first");
    assert_eq!(fx.swarm.hash_stalled_piece_count(), 1);

    // A second v2 peer shows up; the request already in flight is not duplicated.
    let joined = fx.connect(2, true, 1_300);
    assert!(hash_requests(&joined).is_empty());

    // Peer 1 never answers. Nothing rotates before the deadline...
    let deadline = 1_250_u64.saturating_add(BEP52_HASH_REQUEST_TIMEOUT_MS);
    let early = fx.tick(deadline.saturating_sub(1));
    assert!(hash_requests(&early).is_empty());
    assert_eq!(fx.swarm.hash_stalled_piece_count(), 1);

    // ...and the tick that crosses it re-requests the same hashes from the other peer.
    let rotated = fx.tick(deadline);
    let (second_peer, second_key) = single_hash_request(&rotated);
    assert_eq!(second_peer, 2, "the silent peer must be rotated away from");
    assert_eq!(second_key, key);
    assert!(!fx.swarm.has_piece(0), "nothing was verified yet");

    // The second peer answers with a valid proof: the root is installed and the piece verifies.
    let answered = fx.answer(2, key, deadline.saturating_add(50));
    assert_eq!(verify_pieces(&answered), vec![0]);
    assert_eq!(fx.swarm.hash_stalled_piece_count(), 0);
    let _ = fx.swarm.on_piece_verified(
        0,
        Ok(VerifyResult::V2Passed(0)),
        deadline.saturating_add(60),
    );
    assert!(fx.swarm.has_piece(0));
}

#[test]
fn piece_with_no_eligible_v2_peer_becomes_pickable_again() {
    let mut fx = fixture(2);
    // The only peer does not speak v2, so nobody can be asked for hashes.
    let _ = fx.connect(1, false, 1_050);
    let parked = fx.deliver_unverifiable(1, 0, 1_250);
    assert!(hash_requests(&parked).is_empty());
    assert_eq!(fx.swarm.hash_stalled_piece_count(), 1);

    let deadline = 1_250_u64.saturating_add(BEP52_HASH_REQUEST_TIMEOUT_MS);
    let waiting = fx.tick(deadline.saturating_sub(1));
    assert!(!piece_failed(&waiting, 0));
    assert_eq!(
        fx.swarm.hash_stalled_piece_count(),
        1,
        "the piece waits one deadline for an eligible peer to appear"
    );

    let released = fx.tick(deadline);
    assert!(
        piece_failed(&released, 0),
        "piece must be released: {released:?}"
    );
    assert_eq!(
        fx.swarm.hash_stalled_piece_count(),
        0,
        "piece must not stay parked forever"
    );
    assert!(!fx.swarm.has_piece(0), "never verified without a hash");

    // Released means pickable: the block is requested again (from the existing peer, or from the
    // next one to connect if that peer's pipeline is busy).
    let fresh = fx.connect(3, false, deadline.saturating_add(10));
    assert!(
        requests_piece(&released, 0) || requests_piece(&fresh, 0),
        "piece 0 must be downloadable again: {released:?} / {fresh:?}"
    );
}

#[test]
fn parked_piece_is_requested_as_soon_as_an_eligible_peer_appears() {
    let mut fx = fixture(2);
    let _ = fx.connect(1, false, 1_050);
    let parked = fx.deliver_unverifiable(1, 0, 1_250);
    assert!(hash_requests(&parked).is_empty());

    // A v2 peer completes its handshake well inside the wait window.
    let joined = fx.connect(2, true, 6_000);
    let (peer, key) = single_hash_request(&joined);
    assert_eq!(peer, 2);

    let answered = fx.answer(2, key, 6_100);
    assert_eq!(verify_pieces(&answered), vec![0]);
}

#[test]
fn disconnect_mid_request_re_requests_from_another_peer() {
    let mut fx = fixture(2);
    let _ = fx.connect(1, true, 1_050);
    let parked = fx.deliver_unverifiable(1, 0, 1_250);
    let (first_peer, key) = single_hash_request(&parked);
    assert_eq!(first_peer, 1);
    let _ = fx.connect(2, true, 1_300);

    // The peer holding the request goes away; the shard services recovery right after.
    fx.swarm.on_peer_disconnected(PeerKey(1), false);
    let redriven = fx.swarm.service_hash_recovery(1_400);
    let (second_peer, second_key) = single_hash_request(&redriven);
    assert_eq!(second_peer, 2);
    assert_eq!(second_key, key);

    let answered = fx.answer(2, key, 1_500);
    assert_eq!(verify_pieces(&answered), vec![0]);
}

#[test]
fn hash_reject_rotates_then_releases_when_every_peer_refused() {
    let mut fx = fixture(2);
    let _ = fx.connect(1, true, 1_050);
    let parked = fx.deliver_unverifiable(1, 0, 1_250);
    let (first_peer, key) = single_hash_request(&parked);
    assert_eq!(first_peer, 1);
    let _ = fx.connect(2, true, 1_300);

    // First refusal: rotate to the other peer immediately.
    let rotated = fx.reject(1, key, 1_400);
    let (second_peer, second_key) = single_hash_request(&rotated);
    assert_eq!(second_peer, 2);
    assert_eq!(second_key, key);
    assert!(!piece_failed(&rotated, 0));

    // Second refusal: nobody eligible is left, so the piece goes back to the picker instead of
    // waiting forever. It is not verified.
    let released = fx.reject(2, key, 1_500);
    assert!(hash_requests(&released).is_empty());
    assert!(piece_failed(&released, 0), "{released:?}");
    assert_eq!(fx.swarm.hash_stalled_piece_count(), 0);
    assert!(!fx.swarm.has_piece(0));

    // A refusal only excludes a peer for a while: once it lapses the peer is asked again.
    let after_exclusion = 1_500_u64.saturating_add(BEP52_HASH_PEER_EXCLUSION_MS);
    let _ = fx.tick(after_exclusion);
    let _ = fx.connect(3, false, after_exclusion.saturating_add(5));
    // Whoever was asked for the block again delivers it.
    let mut reparked = None;
    for from in [1_u64, 2, 3] {
        let got = fx.swarm.on_peer_events(
            PeerKey(from),
            vec![PeerWireEvent::Piece {
                index: 0,
                begin: 0,
                data: fx.data.get(..16_384).unwrap_or(&[]).to_vec(),
            }],
            &fx.policy,
            &IpBlocklist::new(),
            after_exclusion.saturating_add(10),
        );
        if got
            .iter()
            .any(|e| matches!(e, SwarmEffect::WriteBlockToDisk { piece: 0, .. }))
        {
            let _ = fx.swarm.on_block_write_finished(
                0,
                0,
                PeerKey(from),
                true,
                after_exclusion.saturating_add(11),
            );
            reparked = Some(fx.swarm.on_piece_verified(
                0,
                Ok(VerifyResult::MissingExpectedHash(0)),
                after_exclusion.saturating_add(12),
            ));
            break;
        }
    }
    let reparked = reparked.unwrap_or_else(|| panic!("released piece was never re-requested"));
    let (peer, again) = single_hash_request(&reparked);
    assert!(
        peer == 1 || peer == 2,
        "a previously refusing peer is eligible again"
    );
    assert_eq!(again, key);
}

#[test]
fn retry_budget_bounds_the_number_of_hash_requests_for_one_piece() {
    let mut fx = fixture(2);
    // More silent v2 peers than the retry budget allows attempts.
    let peers = u64::from(BEP52_HASH_RECOVERY_MAX_ATTEMPTS).saturating_add(2);
    for key in 1..=peers {
        let _ = fx.connect(key, true, 1_050);
    }
    let mut now = 1_250_u64;
    let parked = fx.deliver_unverifiable(1, 0, now);
    let mut sent = hash_requests(&parked).len();
    let mut released = false;
    for _ in 0..peers {
        now = now.saturating_add(BEP52_HASH_REQUEST_TIMEOUT_MS);
        let effects = fx.tick(now);
        sent = sent.saturating_add(hash_requests(&effects).len());
        if piece_failed(&effects, 0) {
            released = true;
            break;
        }
    }
    assert!(
        released,
        "the piece must be released once the budget is spent"
    );
    assert_eq!(
        sent,
        usize::try_from(BEP52_HASH_RECOVERY_MAX_ATTEMPTS).unwrap_or(0),
        "exactly the retry budget worth of requests may be sent"
    );
    assert_eq!(fx.swarm.hash_stalled_piece_count(), 0);
    assert!(!fx.swarm.has_piece(0));
}

#[test]
fn identical_outstanding_request_is_not_sent_twice() {
    let mut fx = fixture(2);
    let _ = fx.connect(1, true, 1_050);
    let first = fx.deliver_unverifiable(1, 0, 1_250);
    let (_, key) = single_hash_request(&first);

    // Piece 1 needs the very same hashes: it joins the request in flight.
    let second = fx.deliver_unverifiable(1, 1, 1_260);
    assert!(
        hash_requests(&second).is_empty(),
        "a duplicate request would be answered once and leave the other copy pending forever"
    );
    assert_eq!(fx.swarm.hash_stalled_piece_count(), 2);

    // One answer satisfies both pieces.
    let answered = fx.answer(1, key, 1_300);
    let mut verified = verify_pieces(&answered);
    verified.sort_unstable();
    assert_eq!(verified, vec![0, 1]);
    assert_eq!(fx.swarm.hash_stalled_piece_count(), 0);
}

#[test]
fn emitted_hash_requests_are_accepted_by_the_serving_validator() {
    // Five pieces: the Merkle tree is padded to eight leaves, so the request for the last piece
    // exercises the padded tail.
    let mut fx = fixture(5);
    let _ = fx.connect(1, true, 1_050);
    let mut now = 1_250_u64;
    for piece in [4_u32, 0] {
        let effects = fx.deliver_unverifiable(1, piece, now);
        for (_, (root, base_layer, index, length, proof_layers)) in hash_requests(&effects) {
            assert_eq!(root, fx.pieces_root);
            let query = Bep52HashQuery {
                base_layer,
                index,
                length,
                proof_layers,
            };
            assert_eq!(
                validate_bep52_hash_request(fx.file_len, PIECE_LEN, query),
                Ok(()),
                "a peer running the same validator would reject {query:?}"
            );
            let answered = fx.answer(1, (root, base_layer, index, length, proof_layers), now);
            assert!(
                verify_pieces(&answered).contains(&piece),
                "the answer to our own request must unpark piece {piece}: {answered:?}"
            );
        }
        now = now.saturating_add(100);
    }
    assert_eq!(fx.swarm.hash_stalled_piece_count(), 0);
}

#[test]
fn hash_proofs_are_never_built_from_a_missing_or_short_piece_layer() {
    let pieces = 5_usize;
    let len = pieces.saturating_mul(16_384);
    let (_, data, pieces_root) = build_v2_info_without_layers("serve.bin", PIECE_LEN, 0x77, len);
    let layer = compute_piece_layer(&data, PIECE_LEN).unwrap_or_default();
    let file_len = u64::try_from(len).unwrap_or(0);
    let query = Bep52HashQuery {
        base_layer: 0,
        index: 0,
        length: 8,
        proof_layers: 0,
    };
    assert_eq!(
        validate_bep52_hash_request(file_len, PIECE_LEN, query),
        Ok(())
    );

    // No stored layer, or a truncated one: there is nothing truthful to serve.
    assert_eq!(
        build_bep52_hashes_proof(file_len, PIECE_LEN, &[], None, query),
        None
    );
    assert_eq!(
        build_bep52_hashes_proof(
            file_len,
            PIECE_LEN,
            layer.get(..2).unwrap_or(&[]),
            None,
            query
        ),
        None
    );

    // The complete layer serves a proof that verifies against the real root, and the pieces that
    // exist are never reported as zero hashes.
    let hashes = build_bep52_hashes_proof(file_len, PIECE_LEN, &layer, None, query)
        .unwrap_or_else(|| panic!("complete layer must serve"));
    let verified = verify_bep52_hashes_proof(&pieces_root, file_len, 0, 0, 8, 0, &hashes)
        .unwrap_or_else(|e| panic!("served proof must verify: {e}"));
    assert_eq!(verified.get(..pieces), Some(layer.as_slice()));
    assert!(layer.iter().all(|h| h != &[0_u8; 32]));
}

async fn read_hash_reply(
    stream: &mut dyn TransportStream,
    harness: &SimNetHarness,
) -> Option<PeerMessage> {
    let clock = harness.clock();
    let mut codec = StandardWireCodec::with_config(WireConfig::default());
    let mut ring = WireRingBuffer::with_max_frame_size(256 * 1024);
    let mut skipped_hs = 0_usize;
    let mut buf = vec![0_u8; 16 * 1024];
    let mut decoded = Vec::new();
    for _ in 0..600 {
        clock.advance_ms(10);
        harness.deliver_due_now();
        let Ok(read) = tokio::time::timeout(Duration::from_millis(20), stream.read(&mut buf)).await
        else {
            continue;
        };
        let n = read.ok().filter(|n| *n > 0)?;
        let mut slice = buf.get(..n).unwrap_or(&[]);
        if skipped_hs < bt_wire::HANDSHAKE_LEN {
            let need = bt_wire::HANDSHAKE_LEN
                .saturating_sub(skipped_hs)
                .min(slice.len());
            skipped_hs = skipped_hs.saturating_add(need);
            slice = slice.get(need..).unwrap_or(&[]);
        }
        if slice.is_empty() {
            continue;
        }
        decoded.clear();
        ring.feed_and_decode(slice, &mut codec, &mut decoded).ok()?;
        for msg in decoded.drain(..) {
            if matches!(
                msg,
                PeerMessage::Hashes { .. } | PeerMessage::HashReject { .. }
            ) {
                return Some(msg);
            }
        }
    }
    None
}

/// Starts a seeder that owns every piece of a v2 torrent added without `piece layers`, connects a
/// raw v2 peer to it and returns the seeder's answer to one piece-layer `HashRequest`.
async fn ask_seeder_for_piece_layer(
    file_len: usize,
    piece_len: u32,
    query: Bep52HashQuery,
) -> (PeerMessage, [u8; 32]) {
    let harness = SimNetHarness::new(0x5219_0052 ^ u64::try_from(file_len).unwrap_or(0));
    let clock = harness.clock();
    let (meta, data, pieces_root) =
        build_v2_info_without_layers("layerless.bin", piece_len, 0x99, file_len);
    assert!(meta.piece_layers.is_empty());
    let info_hash = meta.info_hashes.primary_v1_or_truncated();

    let seed_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 30));
    let (seeder, _disk, _backend) = spawn_node(
        &harness,
        &clock,
        ("seed0", seed_ip, "/seed"),
        &[("layerless.bin", data.as_slice())],
        OutboundTransportPreference::Tcp,
        0x52_19,
        |_| {},
    )
    .await;
    let tid = TorrentId(52);
    let resume = all_have_resume(tid, &meta, "/seed");
    seeder
        .add_torrent_with_resume(tid, "/seed", meta, Some(resume), Vec::new(), None)
        .await
        .unwrap_or_else(|e| panic!("add layerless v2 torrent failed: {e}"));

    let peer_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 31));
    harness.add_interface("rawpeer", vec![peer_ip]);
    let peer_transport = harness.transport(clearnet_policy(), "rawpeer", empty_tls());
    let mut stream = peer_transport
        .connect_tcp(TargetEndpoint::SocketAddr(SocketAddr::new(seed_ip, 51413)))
        .await
        .unwrap_or_else(|e| panic!("raw peer connect failed: {e}"));

    let mut out = Vec::new();
    PeerHandshake::new(info_hash, PeerId([0xC7_u8; 20]))
        .with_fast(true)
        .with_v2(true)
        .encode(&mut out);
    let mut codec = StandardWireCodec::with_config(WireConfig::default());
    let _ = codec.encode(
        &PeerMessage::HashRequest {
            pieces_root,
            base_layer: query.base_layer,
            index: query.index,
            length: query.length,
            proof_layers: query.proof_layers,
        },
        &mut out,
    );
    write_exact(&mut *stream, &out)
        .await
        .unwrap_or_else(|e| panic!("raw peer write failed: {e}"));

    let reply = read_hash_reply(&mut *stream, &harness)
        .await
        .unwrap_or_else(|| panic!("seeder never answered the HashRequest"));
    seeder.shutdown().await;
    (reply, pieces_root)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hash_request_for_a_file_without_a_stored_layer_is_rejected_not_zero_filled() {
    // Four 32 KiB pieces; the piece layer sits one level above the 16 KiB block layer.
    let query = Bep52HashQuery {
        base_layer: 1,
        index: 0,
        length: 4,
        proof_layers: 0,
    };
    let (reply, pieces_root) = ask_seeder_for_piece_layer(4 * 32 * 1024, 32 * 1024, query).await;
    match reply {
        PeerMessage::HashReject {
            pieces_root: root,
            base_layer,
            index,
            length,
            ..
        } => {
            assert_eq!(root, pieces_root);
            assert_eq!((base_layer, index, length), (1, 0, 4));
        }
        PeerMessage::Hashes { hashes, .. } => panic!(
            "a seeder without the piece layer must not serve hashes (all zero: {})",
            hashes.iter().all(|h| h == &[0_u8; 32])
        ),
        other => panic!("unexpected reply {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hash_request_for_a_single_piece_file_returns_its_real_root() {
    // 20 KiB in one 32 KiB piece: the only node of the piece layer is the file's root.
    let query = Bep52HashQuery {
        base_layer: 1,
        index: 0,
        length: 1,
        proof_layers: 0,
    };
    let (reply, pieces_root) = ask_seeder_for_piece_layer(20 * 1024, 32 * 1024, query).await;
    match reply {
        PeerMessage::Hashes { hashes, .. } => {
            assert_eq!(hashes, vec![pieces_root]);
            assert_ne!(pieces_root, [0_u8; 32]);
        }
        other => panic!("single-piece file must answer with its root, got {other:?}"),
    }
}

fn build_v2_dup_files_metainfo(
    piece_len: u32,
    seed: u64,
    file_len: usize,
    include_layers: bool,
) -> (
    bt_metainfo::TorrentMetainfo,
    Vec<u8>,
    [u8; 32],
    Vec<[u8; 32]>,
) {
    use std::collections::BTreeMap;

    use bt_bencode::BencodeValue;
    use bt_metainfo::{merkle_root_from_file_bytes, parse_info_bytes, parse_torrent};

    let data = super::common::prng_bytes(seed, file_len);
    let pieces_root = merkle_root_from_file_bytes(&data).unwrap_or([0_u8; 32]);
    let layer = compute_piece_layer(&data, piece_len).unwrap_or_default();

    let mut file_tree: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    for name in [b"dup_a.bin".as_slice(), b"dup_b.bin".as_slice()] {
        let mut leaf_meta: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        leaf_meta.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(file_len).unwrap_or(0)),
        );
        leaf_meta.insert(
            b"pieces root".to_vec(),
            BencodeValue::Bytes(pieces_root.to_vec()),
        );
        let mut leaf_wrap: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        leaf_wrap.insert(Vec::new(), BencodeValue::Dict(leaf_meta));
        file_tree.insert(name.to_vec(), BencodeValue::Dict(leaf_wrap));
    }

    let mut info_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    info_map.insert(b"file tree".to_vec(), BencodeValue::Dict(file_tree));
    info_map.insert(b"meta version".to_vec(), BencodeValue::Int(2));
    info_map.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(b"dup-bundle".to_vec()),
    );
    info_map.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_len)),
    );

    let meta = if include_layers {
        let mut layer_bytes = Vec::new();
        for h in &layer {
            layer_bytes.extend_from_slice(h);
        }
        let mut piece_layers_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        piece_layers_map.insert(pieces_root.to_vec(), BencodeValue::Bytes(layer_bytes));
        let mut root_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        root_map.insert(b"info".to_vec(), BencodeValue::Dict(info_map));
        root_map.insert(
            b"piece layers".to_vec(),
            BencodeValue::Dict(piece_layers_map),
        );
        let raw = bt_bencode::encode_value(&BencodeValue::Dict(root_map));
        parse_torrent(&raw).unwrap_or_else(|e| panic!("parse v2 dup torrent failed: {e}"))
    } else {
        let raw_info = bt_bencode::encode_value(&BencodeValue::Dict(info_map));
        parse_info_bytes(&raw_info).unwrap_or_else(|e| panic!("parse v2 dup info failed: {e}"))
    };
    (meta, data, pieces_root, layer)
}

#[test]
fn h7_duplicate_content_v2_and_hybrid_files_fan_out_hashes_and_preserve_entries() {
    use std::collections::BTreeMap;

    use bt_bencode::BencodeValue;
    use bt_core::layout::build_torrent_layout;
    use bt_metainfo::parse_info_bytes;
    use sha1::{Digest as _, Sha1};

    // 1. Two identical-content files in a layerless v2 torrent (2 pieces each = 4 global pieces).
    let (meta, data, pieces_root, layer) =
        build_v2_dup_files_metainfo(PIECE_LEN, 0xD002, 2_usize.saturating_mul(16_384), false);
    assert_eq!(meta.piece_count(), 4);

    let built = build_torrent_layout(TorrentId(701), "/sim/h7-v2", &meta, None)
        .unwrap_or_else(|e| panic!("build_torrent_layout v2 failed: {e}"));
    let entries = built.v2_files_for_root(&pieces_root);
    assert_eq!(entries.len(), 2, "both duplicate v2 files must be retained");
    assert_eq!(entries.first().map(|e| e.first_global_piece), Some(0));
    assert_eq!(entries.get(1).map(|e| e.first_global_piece), Some(2));

    let (mut swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(701),
            generation: 1,
            local_peer_id: PeerId([0x71_u8; 20]),
            save_path: "/sim/h7-v2".to_owned(),
        },
        meta,
        None,
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("swarm init failed: {e}"));

    let pk = PeerKey(1);
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let policy = clearnet_policy();
    let _ = swarm.on_peer_connected(
        pk,
        SocketAddr::from(([198, 51, 100, 71], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx,
        1_050,
    );
    let hs = PeerHandshake::new(
        swarm.info_hashes.primary_v1_or_truncated(),
        PeerId([0x72_u8; 20]),
    )
    .with_v2(true);
    let mut join_events = vec![PeerWireEvent::HandshakeCompleted(hs)];
    join_events.extend((0_u32..4).map(PeerWireEvent::Have));
    join_events.push(PeerWireEvent::Unchoke);
    let _ = swarm.on_peer_events(pk, join_events, &policy, &IpBlocklist::new(), 1_060);

    // Deliver piece 0 (first file) and piece 2 (second file) while piece layers are missing.
    let block0 = data.get(..16_384).unwrap_or(&[]).to_vec();
    let _ = swarm.on_peer_events(
        pk,
        vec![
            PeerWireEvent::Piece {
                index: 0,
                begin: 0,
                data: block0.clone(),
            },
            PeerWireEvent::Piece {
                index: 2,
                begin: 0,
                data: block0,
            },
        ],
        &policy,
        &IpBlocklist::new(),
        1_100,
    );
    let _ = swarm.on_block_write_finished(0, 0, pk, true, 1_110);
    let _ = swarm.on_block_write_finished(2, 0, pk, true, 1_110);
    let parked0 = swarm.on_piece_verified(0, Ok(VerifyResult::MissingExpectedHash(0)), 1_120);
    let _parked2 = swarm.on_piece_verified(2, Ok(VerifyResult::MissingExpectedHash(2)), 1_130);
    let (_, key) = single_hash_request(&parked0);
    assert_eq!(swarm.hash_stalled_piece_count(), 2);

    let (root, base_layer, index, length, proof_layers) = key;
    let hashes = build_bep52_hashes_proof(
        u64::try_from(data.len()).unwrap_or(0),
        PIECE_LEN,
        &layer,
        None,
        Bep52HashQuery {
            base_layer,
            index,
            length,
            proof_layers,
        },
    )
    .unwrap_or_else(|| panic!("build proof failed"));

    let answered = swarm.on_peer_events(
        pk,
        vec![PeerWireEvent::Hashes {
            pieces_root: root,
            base_layer,
            index,
            length,
            proof_layers,
            hashes,
        }],
        &policy,
        &IpBlocklist::new(),
        1_200,
    );
    let mut verified = verify_pieces(&answered);
    verified.sort_unstable();
    assert_eq!(
        verified,
        vec![0, 2],
        "verified piece layer must unpark both duplicate files' pieces: {answered:?}"
    );
    let updated_global_pieces: Vec<u32> = answered
        .iter()
        .find_map(|eff| match eff {
            SwarmEffect::UpdateDiskV2PieceRoots { roots, .. } => {
                Some(roots.iter().map(|(gp, _)| *gp).collect())
            }
            _ => None,
        })
        .unwrap_or_default();
    assert_eq!(updated_global_pieces, vec![0, 1, 2, 3]);
    assert_eq!(swarm.hash_stalled_piece_count(), 0);

    for gp in [0_u32, 2] {
        let _ = swarm.on_piece_verified(gp, Ok(VerifyResult::V2Passed(gp)), 1_210);
        assert!(swarm.has_piece(gp));
    }

    // 2. Hybrid layout also preserves both duplicate-content entries in `v2_files_by_root`.
    let piece_bytes = 16_384_usize;
    let mut v1_pieces = Vec::new();
    for chunk in data.chunks(piece_bytes) {
        let d: [u8; 20] = Sha1::digest(chunk).into();
        v1_pieces.extend_from_slice(&d);
    }
    for chunk in data.chunks(piece_bytes) {
        let d: [u8; 20] = Sha1::digest(chunk).into();
        v1_pieces.extend_from_slice(&d);
    }
    let mut files_list = Vec::new();
    let mut file_tree: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    for name in [b"dup_a.bin".as_slice(), b"dup_b.bin".as_slice()] {
        let mut f_dict: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        f_dict.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(data.len()).unwrap_or(0)),
        );
        f_dict.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![BencodeValue::Bytes(name.to_vec())]),
        );
        files_list.push(BencodeValue::Dict(f_dict));

        let mut leaf_meta: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        leaf_meta.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(data.len()).unwrap_or(0)),
        );
        leaf_meta.insert(
            b"pieces root".to_vec(),
            BencodeValue::Bytes(pieces_root.to_vec()),
        );
        let mut leaf_wrap: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        leaf_wrap.insert(Vec::new(), BencodeValue::Dict(leaf_meta));
        file_tree.insert(name.to_vec(), BencodeValue::Dict(leaf_wrap));
    }
    let mut h_info: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    h_info.insert(b"file tree".to_vec(), BencodeValue::Dict(file_tree));
    h_info.insert(b"files".to_vec(), BencodeValue::List(files_list));
    h_info.insert(b"meta version".to_vec(), BencodeValue::Int(2));
    h_info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(b"dup-hybrid".to_vec()),
    );
    h_info.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
    h_info.insert(b"pieces".to_vec(), BencodeValue::Bytes(v1_pieces));
    let h_raw = bt_bencode::encode_value(&BencodeValue::Dict(h_info));
    let h_meta =
        parse_info_bytes(&h_raw).unwrap_or_else(|e| panic!("parse hybrid dup info failed: {e}"));
    let h_built = build_torrent_layout(TorrentId(702), "/sim/h7-hybrid", &h_meta, None)
        .unwrap_or_else(|e| panic!("build_torrent_layout hybrid failed: {e}"));
    let h_entries = h_built.v2_files_for_root(&pieces_root);
    assert_eq!(h_entries.len(), 2);
    assert_eq!(h_entries.first().map(|e| e.first_global_piece), Some(0));
    assert_eq!(h_entries.get(1).map(|e| e.first_global_piece), Some(2));
}

async fn read_n_hash_replies(
    stream: &mut dyn TransportStream,
    harness: &SimNetHarness,
    expected: usize,
) -> Vec<PeerMessage> {
    let clock = harness.clock();
    let mut codec = StandardWireCodec::with_config(WireConfig::default());
    let mut ring = WireRingBuffer::with_max_frame_size(256 * 1024);
    let mut skipped_hs = 0_usize;
    let mut buf = vec![0_u8; 16 * 1024];
    let mut decoded = Vec::new();
    let mut out = Vec::new();
    for _ in 0..600 {
        if out.len() >= expected {
            break;
        }
        clock.advance_ms(10);
        harness.deliver_due_now();
        let Ok(read) = tokio::time::timeout(Duration::from_millis(20), stream.read(&mut buf)).await
        else {
            continue;
        };
        let Ok(n) = read else {
            break;
        };
        if n == 0 {
            break;
        }
        let mut slice = buf.get(..n).unwrap_or(&[]);
        if skipped_hs < bt_wire::HANDSHAKE_LEN {
            let need = bt_wire::HANDSHAKE_LEN
                .saturating_sub(skipped_hs)
                .min(slice.len());
            skipped_hs = skipped_hs.saturating_add(need);
            slice = slice.get(need..).unwrap_or(&[]);
        }
        if slice.is_empty() {
            continue;
        }
        decoded.clear();
        if ring
            .feed_and_decode(slice, &mut codec, &mut decoded)
            .is_err()
        {
            break;
        }
        for msg in decoded.drain(..) {
            if matches!(
                msg,
                PeerMessage::Hashes { .. } | PeerMessage::HashReject { .. }
            ) {
                out.push(msg);
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h7_hash_request_served_when_only_first_duplicate_file_is_complete() {
    let piece_len = 32_768_u32;
    let file_len = 2_usize.saturating_mul(32_768);
    let (meta, data, pieces_root, _layer) =
        build_v2_dup_files_metainfo(piece_len, 0xD007, file_len, true);
    let info_hash = meta.info_hashes.primary_v1_or_truncated();

    let harness = SimNetHarness::new(0x5219_0077);
    let clock = harness.clock();
    let seed_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40));
    let (seeder, _disk, _backend) = spawn_node(
        &harness,
        &clock,
        ("seed_h7", seed_ip, "/seed_h7"),
        &[
            ("dup_a.bin", data.as_slice()),
            ("dup_b.bin", data.as_slice()),
        ],
        OutboundTransportPreference::Tcp,
        0x77_07,
        |_| {},
    )
    .await;

    let tid = TorrentId(703);
    let mut resume = all_have_resume(tid, &meta, "/seed_h7");
    let mut partial_bf = bt_state::CompactBitfield::new(4);
    // Only the FIRST duplicate file (global pieces 0 and 1) is complete locally;
    // the second duplicate file (global pieces 2 and 3) is incomplete.
    partial_bf.set(0, true);
    partial_bf.set(1, true);
    resume.have_bitfield = partial_bf.into_bytes();
    resume.left = u64::try_from(file_len).unwrap_or(0);

    seeder
        .add_torrent_with_resume(tid, "/seed_h7", meta, Some(resume), Vec::new(), None)
        .await
        .unwrap_or_else(|e| panic!("add dup v2 torrent failed: {e}"));

    let peer_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 41));
    harness.add_interface("rawpeer_h7", vec![peer_ip]);
    let peer_transport = harness.transport(clearnet_policy(), "rawpeer_h7", empty_tls());
    let mut stream = peer_transport
        .connect_tcp(TargetEndpoint::SocketAddr(SocketAddr::new(seed_ip, 51413)))
        .await
        .unwrap_or_else(|e| panic!("raw peer connect failed: {e}"));

    let mut out = Vec::new();
    PeerHandshake::new(info_hash, PeerId([0xD7_u8; 20]))
        .with_fast(true)
        .with_v2(true)
        .encode(&mut out);
    let mut codec = StandardWireCodec::with_config(WireConfig::default());
    // Request piece-layer hashes (base_layer=1) and block-layer hashes (base_layer=0).
    let _ = codec.encode(
        &PeerMessage::HashRequest {
            pieces_root,
            base_layer: 1,
            index: 0,
            length: 2,
            proof_layers: 0,
        },
        &mut out,
    );
    let _ = codec.encode(
        &PeerMessage::HashRequest {
            pieces_root,
            base_layer: 0,
            index: 0,
            length: 2,
            proof_layers: 1,
        },
        &mut out,
    );
    write_exact(&mut *stream, &out)
        .await
        .unwrap_or_else(|e| panic!("raw peer write failed: {e}"));

    let replies = read_n_hash_replies(&mut *stream, &harness, 2).await;
    assert_eq!(
        replies.len(),
        2,
        "expected 2 Hashes replies, got {replies:?}"
    );
    for reply in replies {
        match reply {
            PeerMessage::Hashes {
                pieces_root: r,
                base_layer,
                index,
                length,
                proof_layers,
                hashes,
            } => {
                assert_eq!(r, pieces_root);
                assert!(
                    verify_bep52_hashes_proof(
                        &pieces_root,
                        u64::try_from(file_len).unwrap_or(0),
                        base_layer,
                        index,
                        length,
                        proof_layers,
                        &hashes,
                    )
                    .is_ok(),
                    "served Hashes proof at base_layer={base_layer} must verify"
                );
            }
            other => panic!("expected Hashes for first complete duplicate file, got {other:?}"),
        }
    }

    seeder.shutdown().await;
}
