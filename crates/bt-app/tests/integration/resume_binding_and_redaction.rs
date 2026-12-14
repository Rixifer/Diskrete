//! Regressions for daemon resume `info_hashes` binding and CLI flag error redaction.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use bt_bencode::BencodeValue;
use bt_core::{SwarmDisk, TorrentExtrasRecord};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_metainfo::{TorrentId, parse_torrent};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage};
use bt_state::{SqliteStateStore, StateStore, StateStoreConfig, TorrentResumeRecord, VaultKey};
use bt_sys::LocalIpcEndpoint;
use sha1::{Digest as _, Sha1};

use bt_app::{DaemonConfig, DaemonInstance, parse_daemon_args_from};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let dir = std::env::temp_dir().join(format!("bt_app_rb_{:08x}", u32::from_le_bytes(raw)));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
        Self(dir)
    }

    fn ipc_endpoint(&self) -> LocalIpcEndpoint {
        #[cfg(unix)]
        {
            LocalIpcEndpoint::from_data_dir(&self.0)
        }
        #[cfg(windows)]
        {
            let mut raw = [0_u8; 4];
            let _ = getrandom::fill(&mut raw);
            let name = format!(r"\\.\pipe\bt-app-rb-{:08x}", u32::from_le_bytes(raw));
            LocalIpcEndpoint::from_raw(&name)
                .unwrap_or_else(|e| panic!("pipe endpoint failed: {e}"))
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn empty_tls() -> StrictTlsConfig {
    StrictTlsConfig::with_custom_roots(Vec::new())
        .unwrap_or_else(|e| panic!("empty tls failed: {e}"))
}

fn build_torrent(name: &str, seed: u8) -> Vec<u8> {
    let payload = vec![seed; 32 * 1024];
    let mut pieces = Vec::new();
    for ch in payload.chunks(16 * 1024) {
        pieces.extend_from_slice(&Sha1::digest(ch));
    }
    let info = BencodeValue::Dict(BTreeMap::from([
        (b"length".to_vec(), BencodeValue::Int(32_768)),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        ),
        (b"piece length".to_vec(), BencodeValue::Int(16_384)),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]));
    let root = BencodeValue::Dict(BTreeMap::from([(b"info".to_vec(), info)]));
    bt_bencode::encode_value(&root)
}

#[tokio::test]
async fn daemon_restore_discards_resume_record_with_mismatched_info_hashes() {
    let tmp = TempDir::new();
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("downloads");
    std::fs::create_dir_all(&data_dir).unwrap_or_else(|e| panic!("{e}"));
    std::fs::create_dir_all(&save_root).unwrap_or_else(|e| panic!("{e}"));

    let key = VaultKey::from_bytes([0x7C_u8; 32]);
    let state = Arc::new(
        SqliteStateStore::open(StateStoreConfig::with_key(data_dir.join("state.db"), key))
            .unwrap_or_else(|e| panic!("sqlite open failed: {e}")),
    );

    let tid = TorrentId(42);
    let raw_a = build_torrent("torrent_a.bin", 0x11);
    let meta_a = parse_torrent(&raw_a).unwrap_or_else(|e| panic!("{e}"));
    let raw_b = build_torrent("torrent_b.bin", 0x22);
    let meta_b = parse_torrent(&raw_b).unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(meta_a.info_hashes, meta_b.info_hashes);

    // Inject a mismatched resume record (torrent A's info_hashes + all-1 bitfield) paired
    // with torrent B's `torrent_info:{id}` and `torrent_extras:{id}`.
    let mut bad_resume = TorrentResumeRecord::new(
        tid,
        meta_a.info_hashes,
        save_root.to_string_lossy().into_owned(),
        2,
    );
    bad_resume.have_bitfield = vec![0b1100_0000];
    bad_resume.paused = true;
    state
        .save_torrent(&bad_resume)
        .await
        .unwrap_or_else(|e| panic!("save_torrent failed: {e}"));
    state
        .save_meta(&format!("torrent_info:{}", tid.0), &meta_b.raw_info_bytes)
        .await
        .unwrap_or_else(|e| panic!("save_meta info failed: {e}"));
    let extras_bytes = serde_json::to_vec(&TorrentExtrasRecord::default())
        .unwrap_or_else(|e| panic!("encode extras failed: {e}"));
    state
        .save_meta(&format!("torrent_extras:{}", tid.0), &extras_bytes)
        .await
        .unwrap_or_else(|e| panic!("save_meta extras failed: {e}"));

    let harness = SimNetHarness::new(0xA990_0001);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 9, 10))]);
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let clock = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xA990_0002);
    sim_disk.set_mounted(&save_root.to_string_lossy(), true);
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));

    let daemon = DaemonInstance::start_with_backends(
        DaemonConfig {
            data_dir,
            approved_save_roots: vec![save_root],
            local_ipc: Some(tmp.ipc_endpoint()),
            enable_tcp_listener: false,
            enable_utp: false,
            enable_dht: false,
            ..DaemonConfig::default()
        },
        clock,
        transport,
        disk as Arc<dyn SwarmDisk>,
        Arc::clone(&state) as Arc<dyn StateStore>,
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("DaemonInstance::start_with_backends failed: {e}"));

    let snap = daemon
        .session()
        .torrent_status(tid)
        .await
        .unwrap_or_else(|| panic!("torrent B must still be restored without stale resume"));
    assert_eq!(snap.info_hashes, meta_b.info_hashes);
    assert_eq!(
        snap.num_have, 0,
        "mismatched resume bitfield must never be applied to torrent B"
    );

    let _ = daemon.shutdown().await;
}

#[test]
fn cli_compartment_and_dns_parse_errors_redact_raw_values() {
    let cases = [
        (
            vec![
                "--compartment-mode",
                "socks5",
                "--socks5-endpoint",
                "user:secret_pass@proxy",
            ],
            "secret_pass",
        ),
        (
            vec![
                "--compartment-mode",
                "socks5",
                "--socks5-endpoint",
                "user:secret_pass@proxy:1080",
            ],
            "secret_pass",
        ),
        (
            vec![
                "--compartment-mode",
                "socks5",
                "--socks5-endpoint",
                "secret_host_only:0",
            ],
            "secret_host_only",
        ),
        (
            vec!["--compartment-mode", "secret_invalid_mode_xyz"],
            "secret_invalid_mode_xyz",
        ),
        (
            vec![
                "--compartment-mode",
                "i2p_sam",
                "--i2p-sam",
                "secret_sam_host:badport",
            ],
            "secret_sam_host",
        ),
        (
            vec!["--dns-policy", "https://token123@dns.example/query"],
            "token123",
        ),
        (
            vec!["--trusted-proxy-header", "secret_hdr_val"],
            "secret_hdr_val",
        ),
    ];

    for (args, secret) in cases {
        let Err(err) = parse_daemon_args_from(&args) else {
            panic!("expected parse failure for {args:?}");
        };
        assert!(
            !err.contains(secret),
            "parse error for {args:?} leaked raw value '{secret}': {err}"
        );
    }
}

#[tokio::test]
async fn daemon_restore_magnet_prefers_authoritative_vault_and_clears_inline_tr_on_unbound() {
    let tmp = TempDir::new();
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("downloads");
    std::fs::create_dir_all(&data_dir).unwrap_or_else(|e| panic!("{e}"));
    std::fs::create_dir_all(&save_root).unwrap_or_else(|e| panic!("{e}"));

    let key = VaultKey::from_bytes([0x8D_u8; 32]);
    let state = Arc::new(
        SqliteStateStore::open(StateStoreConfig::with_key(data_dir.join("state.db"), key))
            .unwrap_or_else(|e| panic!("sqlite open failed: {e}")),
    );

    let save_root_str = save_root.to_string_lossy().into_owned();
    let hash_a = bt_metainfo::InfoHashSet::V1(bt_metainfo::InfoHashV1([0x11_u8; 20]));
    let hash_b = bt_metainfo::InfoHashSet::V1(bt_metainfo::InfoHashV1([0x22_u8; 20]));
    let hash_c = bt_metainfo::InfoHashSet::V1(bt_metainfo::InfoHashV1([0x33_u8; 20]));

    let tid_vault_override = TorrentId(43);
    let tid_vault_empty = TorrentId(44);
    let tid_unbound = TorrentId(45);

    for (tid, hashes, hex_byte, label) in [
        (tid_vault_override, hash_a, "11", "vault-override"),
        (tid_vault_empty, hash_b, "22", "vault-empty"),
        (tid_unbound, hash_c, "33", "unbound-clear"),
    ] {
        let mut rec = TorrentResumeRecord::new(tid, hashes, save_root_str.clone(), 0);
        rec.paused = true;
        state
            .save_torrent(&rec)
            .await
            .unwrap_or_else(|e| panic!("save_torrent failed: {e}"));

        let extras = TorrentExtrasRecord {
            magnet_uri: Some(format!(
                "magnet:?xt=urn:btih:{}&dn={label}&tr=https%3A%2F%2Finline-stale.example%2Fannounce&ws=https%3A%2F%2Finline-stale.example%2Fseed",
                hex_byte.repeat(20)
            )),
            ..TorrentExtrasRecord::default()
        };
        let extras_bytes =
            serde_json::to_vec(&extras).unwrap_or_else(|e| panic!("encode extras: {e}"));
        state
            .save_meta(&format!("torrent_extras:{}", tid.0), &extras_bytes)
            .await
            .unwrap_or_else(|e| panic!("save_meta extras failed: {e}"));
    }

    // Bound vault record with authoritative tracker tier (must replace inline `tr=`).
    let secret_override = bt_core::swarm::TorrentSecretsRecord::bound_to(
        &hash_a,
        vec![vec!["https://vault-auth.example/announce".to_owned()]],
        vec!["https://vault-auth.example/seed".to_owned()],
    );
    let encoded_override = secret_override
        .encode()
        .unwrap_or_else(|| panic!("encode override secret failed"));
    state
        .store_secret(
            &format!("torrent_trackers:{}", tid_vault_override.0),
            &encoded_override,
        )
        .await
        .unwrap_or_else(|e| panic!("store override secret: {e}"));

    // Bound vault record with empty trackers (must clear inline `tr=`).
    let secret_empty =
        bt_core::swarm::TorrentSecretsRecord::bound_to(&hash_b, Vec::new(), Vec::new());
    let encoded_empty = secret_empty
        .encode()
        .unwrap_or_else(|| panic!("encode empty secret failed"));
    state
        .store_secret(
            &format!("torrent_trackers:{}", tid_vault_empty.0),
            &encoded_empty,
        )
        .await
        .unwrap_or_else(|e| panic!("store empty secret: {e}"));

    // Unbound legacy row (must fail closed and clear inline `tr=`).
    state
        .store_secret(
            &format!("torrent_trackers:{}", tid_unbound.0),
            b"legacy-unbound-secret",
        )
        .await
        .unwrap_or_else(|e| panic!("store unbound secret: {e}"));

    let harness = SimNetHarness::new(0xA990_0010);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 9, 11))]);
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let clock = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xA990_0011);
    sim_disk.set_mounted(&save_root_str, true);
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));

    let daemon = DaemonInstance::start_with_backends(
        DaemonConfig {
            data_dir,
            approved_save_roots: vec![save_root],
            local_ipc: Some(tmp.ipc_endpoint()),
            enable_tcp_listener: false,
            enable_utp: false,
            enable_dht: false,
            ..DaemonConfig::default()
        },
        clock,
        transport,
        disk as Arc<dyn SwarmDisk>,
        Arc::clone(&state) as Arc<dyn StateStore>,
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("DaemonInstance::start_with_backends failed: {e}"));

    let trackers_override = daemon
        .session()
        .torrent_trackers(tid_vault_override)
        .await
        .unwrap_or_else(|| panic!("override torrent missing"));
    assert_eq!(trackers_override.len(), 1);
    assert!(
        trackers_override
            .first()
            .is_some_and(|t| t.url.contains("vault-auth.example")),
        "bound vault tracker must override inline tr=: {trackers_override:?}"
    );
    assert!(
        !trackers_override
            .iter()
            .any(|t| t.url.contains("inline-stale.example")),
        "inline tr= must not leak alongside vault record: {trackers_override:?}"
    );

    let trackers_empty = daemon
        .session()
        .torrent_trackers(tid_vault_empty)
        .await
        .unwrap_or_else(|| panic!("empty-vault torrent missing"));
    assert!(
        trackers_empty.is_empty(),
        "empty bound vault record must clear inline tr=: {trackers_empty:?}"
    );

    let trackers_unbound = daemon
        .session()
        .torrent_trackers(tid_unbound)
        .await
        .unwrap_or_else(|| panic!("unbound torrent missing"));
    assert!(
        trackers_unbound.is_empty(),
        "unbound vault row must clear inline tr=: {trackers_unbound:?}"
    );

    let _ = daemon.shutdown().await;
}
