//! Regression suite: completion is re-armed when the wanted set grows.
//!
//! A torrent that finished with one file selected used to stay "completed" forever: enabling
//! another file downloaded it without a second `TorrentCompleted`, so the newly written files
//! skipped the post-completion flush, quarantine inspection and Mark-of-the-Web pass that the
//! event drives.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::common::{all_have_resume, build_v1_torrent, clearnet_policy, pump_until, spawn_node};
use bt_core::peer_conn::{PeerTransportKind, PeerTxCmd};
use bt_core::peer_table::PeerKey;
use bt_core::{
    OutboundTransportPreference, PeerId, PeerSource, SwarmEffect, SwarmEvent, SwarmIdentity,
    SwarmInitConfig, TorrentId, TorrentSwarm,
};
use bt_disk::VerifyResult;
use bt_net::SimNetHarness;
use bt_sim::VirtualStorage;
use bt_wire::{IpBlocklist, PeerHandshake, PeerWireEvent};

fn completed_events(effects: &[SwarmEffect]) -> usize {
    effects
        .iter()
        .filter(|e| {
            matches!(
                e,
                SwarmEffect::EmitEvent(SwarmEvent::TorrentCompleted { .. })
            )
        })
        .count()
}

fn requested_pieces(effects: &[SwarmEffect]) -> Vec<u32> {
    effects
        .iter()
        .filter_map(|e| match e {
            SwarmEffect::SendPeerCmd(_, PeerTxCmd::QueueRequest { index, .. }) => Some(*index),
            _ => None,
        })
        .collect()
}

#[test]
fn enabling_another_file_after_completion_emits_torrent_completed_again() {
    // Two files of exactly one 16 KiB piece each.
    let (meta, files) = build_v1_torrent(
        "bundle",
        16_384,
        &[("a.bin", 1, 16_384), ("b.bin", 2, 16_384)],
        &[],
    );
    let (mut swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(11),
            generation: 1,
            local_peer_id: PeerId([1_u8; 20]),
            save_path: "/sim/rearm".to_owned(),
        },
        meta,
        None,
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("swarm init failed: {e}"));
    let policy = clearnet_policy();
    let pk = PeerKey(1);

    // Only the first file is wanted.
    let _ = swarm
        .set_selected_files(&[0], false, None, 1_010)
        .unwrap_or_else(|e| panic!("select failed: {e}"));
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let _ = swarm.on_peer_connected(
        pk,
        SocketAddr::from(([198, 51, 100, 5], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx,
        1_020,
    );
    let hs = PeerHandshake::new(
        swarm.info_hashes.primary_v1_or_truncated(),
        PeerId([2_u8; 20]),
    );
    let connected = swarm.on_peer_events(
        pk,
        vec![
            PeerWireEvent::HandshakeCompleted(hs),
            PeerWireEvent::Have(0),
            PeerWireEvent::Have(1),
            PeerWireEvent::Unchoke,
        ],
        &policy,
        &IpBlocklist::new(),
        1_030,
    );
    assert_eq!(
        requested_pieces(&connected),
        vec![0],
        "only the selected file is requested"
    );

    let deliver = |swarm: &mut TorrentSwarm, piece: u32, now_ms: u64| -> Vec<SwarmEffect> {
        let data = files
            .get(usize::try_from(piece).unwrap_or(usize::MAX))
            .map(|f| f.1.clone())
            .unwrap_or_default();
        let wrote = swarm.on_peer_events(
            pk,
            vec![PeerWireEvent::Piece {
                index: piece,
                begin: 0,
                data,
            }],
            &policy,
            &IpBlocklist::new(),
            now_ms,
        );
        assert!(
            wrote.iter().any(
                |e| matches!(e, SwarmEffect::WriteBlockToDisk { piece: p, .. } if *p == piece)
            ),
            "piece {piece} was not accepted: {wrote:?}"
        );
        let _ = swarm.on_block_write_finished(piece, 0, pk, true, now_ms);
        swarm.on_piece_verified(piece, Ok(VerifyResult::V1Passed(piece)), now_ms)
    };

    // First completion: one event, seeding clock starts, peer becomes not interested without
    // disconnecting (partial torrent still needs the seeder in case more files are selected later).
    let first = deliver(&mut swarm, 0, 1_100);
    assert_eq!(completed_events(&first), 1);
    assert_eq!(swarm.seeding_started_ms, Some(1_100));
    assert!(swarm.status_snapshot().is_finished);
    assert!(first.iter().any(|e| matches!(
        e,
        SwarmEffect::SendPeerCmd(peer, PeerTxCmd::SetAmInterested(false)) if *peer == pk
    )));
    assert!(!first.iter().any(|e| matches!(
        e,
        SwarmEffect::DisconnectPeer { peer_key, .. } if *peer_key == pk
    )));

    // Re-applying a selection that adds nothing leaves the completed state alone.
    let same = swarm
        .set_selected_files(&[0], false, None, 1_200)
        .unwrap_or_else(|e| panic!("select failed: {e}"));
    assert_eq!(completed_events(&same), 0);
    assert_eq!(swarm.seeding_started_ms, Some(1_100));

    // Growing the wanted set re-arms completion: the torrent is downloading again, re-arms
    // interest in the connected seeder, and clears seeding clocks until the second completion.
    let grown = swarm
        .set_selected_files(&[0, 1], false, None, 1_300)
        .unwrap_or_else(|e| panic!("select failed: {e}"));
    assert_eq!(completed_events(&grown), 0);
    assert_eq!(swarm.seeding_started_ms, None);
    assert_eq!(swarm.inactive_seeding_started_ms, None);
    assert!(!swarm.status_snapshot().is_finished);
    assert!(grown.iter().any(|e| matches!(
        e,
        SwarmEffect::SendPeerCmd(peer, PeerTxCmd::SetAmInterested(true)) if *peer == pk
    )));
    assert_eq!(
        requested_pieces(&grown),
        vec![1],
        "the newly enabled file is requested"
    );

    // Second completion: all torrent pieces are now present (full seed), so the event fires again
    // and the seed-to-seed connection is closed cleanly without banning.
    let second = deliver(&mut swarm, 1, 1_400);
    assert_eq!(completed_events(&second), 1);
    assert_eq!(swarm.seeding_started_ms, Some(1_400));
    assert!(swarm.status_snapshot().is_finished);
    assert!(second.iter().any(|e| matches!(
        e,
        SwarmEffect::DisconnectPeer {
            peer_key,
            ban: false,
            ..
        } if *peer_key == pk
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_reports_completion_again_after_another_file_is_enabled() {
    let harness = SimNetHarness::new(0x5219_0011);
    let clock = harness.clock();
    let (meta, files) = build_v1_torrent(
        "bundle",
        16_384,
        &[("a.bin", 71, 3 * 16_384), ("b.bin", 72, 2 * 16_384)],
        &[],
    );
    let file_a = files.first().cloned().unwrap_or_default();
    let file_b = files.get(1).cloned().unwrap_or_default();
    let seed_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 80));
    let (seeder, _sd, _sb) = spawn_node(
        &harness,
        &clock,
        ("rseed", seed_ip, "/seed"),
        &[
            (file_a.0.as_str(), file_a.1.as_slice()),
            (file_b.0.as_str(), file_b.1.as_slice()),
        ],
        OutboundTransportPreference::Tcp,
        0x81,
        |_| {},
    )
    .await;
    let (leecher, leech_disk, leech_backend) = spawn_node(
        &harness,
        &clock,
        (
            "rleech",
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 81)),
            "/leech",
        ),
        &[],
        OutboundTransportPreference::Tcp,
        0x82,
        |_| {},
    )
    .await;

    let tid = TorrentId(11);
    let resume = all_have_resume(tid, &meta, "/seed");
    seeder
        .add_torrent_with_resume(tid, "/seed", meta.clone(), Some(resume), Vec::new(), None)
        .await
        .unwrap_or_else(|e| panic!("seeder add failed: {e}"));
    let seed_addr = seeder
        .tcp_listen_addr()
        .unwrap_or_else(|| panic!("missing seeder listener"));

    let mut events = leecher.subscribe_events();
    // Start paused so the selection is in place before anything is downloaded.
    leecher
        .add_torrent_with_resume_paused(
            tid,
            "/leech",
            meta,
            None,
            vec![(seed_addr, PeerSource::MagnetHint)],
            None,
            true,
        )
        .await
        .unwrap_or_else(|e| panic!("leecher add failed: {e}"));
    leecher
        .set_selected_files(tid, vec![0], true)
        .await
        .unwrap_or_else(|e| panic!("select first file failed: {e}"));

    let mut completions = 0_usize;
    let mut count_completions = |events: &mut tokio::sync::broadcast::Receiver<SwarmEvent>| {
        while let Ok(ev) = events.try_recv() {
            if matches!(ev, SwarmEvent::TorrentCompleted { id } if id == tid) {
                completions = completions.saturating_add(1);
            }
        }
        completions
    };

    let leecher_ref = &leecher;
    let first_done = pump_until(&harness, &clock, 10, 3_000, || async move {
        leecher_ref
            .torrent_status(tid)
            .await
            .is_some_and(|s| s.is_finished && s.num_have == 3)
    })
    .await;
    assert!(
        first_done,
        "first file never completed: {:?}",
        leecher.torrent_status(tid).await
    );
    // Give the completion event a moment to be broadcast, then let more time pass: nothing else
    // may complete while only one file is selected.
    let _ = pump_until(&harness, &clock, 10, 50, || async { false }).await;
    assert_eq!(
        count_completions(&mut events),
        1,
        "one file selected, one completion"
    );

    leecher
        .set_selected_files(tid, vec![0, 1], true)
        .await
        .unwrap_or_else(|e| panic!("select second file failed: {e}"));
    let second_done = pump_until(&harness, &clock, 10, 3_000, || async move {
        leecher_ref
            .torrent_status(tid)
            .await
            .is_some_and(|s| s.is_finished && s.num_have == s.num_pieces)
    })
    .await;
    assert!(second_done, "second file never completed");
    let _ = pump_until(&harness, &clock, 10, 50, || async { false }).await;
    assert_eq!(
        count_completions(&mut events),
        2,
        "enabling another file must produce a second TorrentCompleted (and with it the \
         post-completion flush and quarantine pass)"
    );

    assert!(leech_disk.flush_torrent(tid).await.is_ok());
    leech_backend.with_disk(|d| {
        let mut got = vec![0_u8; file_b.1.len()];
        assert!(d.read_at("/leech", &file_b.0, 0, &mut got).is_ok());
        assert_eq!(got, file_b.1);
    });

    leecher.shutdown().await;
    seeder.shutdown().await;
}
