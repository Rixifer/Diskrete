//! Tests for `diskrete-ctl publish` (argument parsing, offline `.torrent` creation, `--force`
//! overwrite protection, deterministic multi-thread output, passkey redaction, and live `--seed`
//! daemon import).

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bt_api::ControlClient;
use bt_app::daemon::{VaultKeySources, resolve_or_init_vault_key_with};
use bt_app::{CliCommand, DaemonConfig, DaemonInstance, execute_publish_cli, parse_cli_args};
use bt_core::SwarmDisk;
use bt_disk::{BtDiskEngine, DiskConfig, OsCacheMode, OsStorageBackend, StorageBackend};
use bt_metainfo::{TorrentId, TorrentVersion, parse_torrent};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock};
use bt_state::{SqliteStateStore, StateStore, StateStoreConfig};

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let mut raw = [0_u8; 4];
    must(getrandom::fill(&mut raw), "temp dir nonce");
    let id = u32::from_le_bytes(raw);
    let dir = std::env::temp_dir().join(format!("bt-pub-{tag}-{id:08x}"));
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    dir
}

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut cur = seed;
    for idx in 0..len {
        cur = cur
            .wrapping_mul(37)
            .wrapping_add(u8::try_from(idx % 251).unwrap_or(1));
        out.push(cur);
    }
    out
}

#[tokio::test]
async fn publish_cli_parses_writes_deterministically_protects_overwrite_and_seeds_daemon() {
    let root = make_temp_dir("cli");
    let data_dir = root.join("daemon");
    let content_dir = root.join("my-album");
    must(std::fs::create_dir_all(&data_dir), "mkdir daemon");
    must(std::fs::create_dir_all(&content_dir), "mkdir album");
    must(
        std::fs::write(content_dir.join("01-track.flac"), pattern_bytes(35_000, 5)),
        "write track 1",
    );
    must(
        std::fs::write(content_dir.join("02-track.flac"), pattern_bytes(22_000, 9)),
        "write track 2",
    );
    must(
        std::fs::write(content_dir.join("Thumbs.db"), b"windows-junk"),
        "write Thumbs.db",
    );

    let out_a = root.join("out-a.torrent");
    let out_b = root.join("out-b.torrent");
    let raw_secret_tracker = "https://priv.example/aabbccddeeff00112233445566778899/announce";

    let parsed1 = must(
        parse_cli_args([
            "publish",
            &content_dir.to_string_lossy(),
            "-o",
            &out_a.to_string_lossy(),
            "--format",
            "hybrid",
            "--piece-size",
            "16K",
            "--private",
            "--source",
            "OPS",
            "-t",
            raw_secret_tracker,
            "--deterministic",
            "--threads",
            "1",
        ]),
        "parse publish 1",
    );
    let CliCommand::Publish(ref args1) = parsed1.command else {
        panic!("expected Publish command");
    };
    assert_eq!(args1.version, TorrentVersion::Hybrid);
    assert_eq!(args1.piece_length, Some(16_384));
    assert!(args1.is_private);
    assert_eq!(args1.source.as_deref(), Some("OPS"));

    let out1 = must(execute_publish_cli(args1, None).await, "execute publish 1");
    assert!(!out1.human_text.contains("aabbccddeeff00112233445566778899"));
    assert!(
        !out1
            .json
            .to_string()
            .contains("aabbccddeeff00112233445566778899")
    );
    assert!(
        out1.json
            .get("magnet_uri")
            .is_some_and(serde_json::Value::is_null)
    );

    // Re-running without `--force` targeting the same output file fails closed.
    let err_overwrite = execute_publish_cli(args1, None).await;
    assert!(err_overwrite.is_err());

    // Multi-thread deterministic run produces identical `.torrent` bytes, and `--force` overwrites.
    let parsed2 = must(
        parse_cli_args([
            "publish",
            &content_dir.to_string_lossy(),
            "--out",
            &out_b.to_string_lossy(),
            "--format",
            "hybrid",
            "--piece-size",
            "16384",
            "--private",
            "--source",
            "OPS",
            "--tracker",
            raw_secret_tracker,
            "--deterministic",
            "--threads",
            "3",
        ]),
        "parse publish 2",
    );
    let CliCommand::Publish(ref args2) = parsed2.command else {
        panic!("expected Publish 2");
    };
    let _ = must(execute_publish_cli(args2, None).await, "execute publish 2");
    let bytes1 = must(std::fs::read(&out_a), "read out_a");
    let bytes2 = must(std::fs::read(&out_b), "read out_b");
    assert_eq!(bytes1, bytes2);
    let parsed_torrent = must(parse_torrent(&bytes1), "parse published torrent");
    assert_eq!(parsed_torrent.version, TorrentVersion::Hybrid);
    assert!(parsed_torrent.is_private);
    assert_eq!(parsed_torrent.source().as_deref(), Some("OPS"));
    assert_eq!(parsed_torrent.real_files().count(), 2);

    // Force overwrite succeeds cleanly.
    let mut forced_args = (**args1).clone();
    forced_args.force = true;
    let _ = must(
        execute_publish_cli(&forced_args, None).await,
        "force publish",
    );

    // Live daemon `--seed` test with OsStorageBackend so recheck passes too.
    let pass_file = root.join("vault.pass");
    must(
        std::fs::write(&pass_file, "publish-vault-passphrase-123"),
        "write pass",
    );
    let vkey = must(
        resolve_or_init_vault_key_with(
            &data_dir,
            &VaultKeySources {
                passphrase_file: Some(pass_file),
                ..VaultKeySources::default()
            },
        ),
        "init vault key",
    );
    let state = Arc::new(must(
        SqliteStateStore::open(StateStoreConfig::with_key(data_dir.join("state.db"), vkey)),
        "open sqlite",
    ));

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4C02_0001);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 77, 1, 2));
    harness.add_interface("eth0", vec![ip]);
    let empty_tls = must(StrictTlsConfig::with_custom_roots(Vec::new()), "empty tls");
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        empty_tls,
    ));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let os_backend: Arc<dyn StorageBackend> =
        Arc::new(OsStorageBackend::new(64, OsCacheMode::Auto, false));
    let disk: Arc<dyn SwarmDisk> = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        os_backend,
        Arc::clone(&clock_dyn),
    ));

    let dcfg = DaemonConfig {
        data_dir: data_dir.clone(),
        listen_port: 0,
        enable_dht: false,
        approved_save_roots: vec![root.clone()],
        ..DaemonConfig::default()
    };

    let daemon = must(
        DaemonInstance::start_with_backends(
            dcfg,
            clock_dyn,
            transport,
            disk,
            state as Arc<dyn StateStore>,
            None,
        )
        .await,
        "start daemon",
    );

    let ctl = ControlClient::for_local_ipc(daemon.local_ipc_endpoint().clone());
    let parsed_seed = must(
        parse_cli_args([
            "publish",
            &content_dir.to_string_lossy(),
            "-o",
            &out_a.to_string_lossy(),
            "--force",
            "--format",
            "hybrid",
            "--piece-size",
            "16K",
            "--private",
            "--source",
            "OPS",
            "--seed",
            "--category",
            "music",
            "--tag",
            "flac",
        ]),
        "parse publish --seed",
    );
    let CliCommand::Publish(ref seed_args) = parsed_seed.command else {
        panic!("expected Publish seed command");
    };
    let seed_out = must(
        execute_publish_cli(seed_args, Some(&ctl)).await,
        "execute publish --seed",
    );
    let seeded_id_u64 = must(
        seed_out
            .json
            .get("seeded_torrent_id")
            .and_then(serde_json::Value::as_u64)
            .ok_or("missing seeded_torrent_id"),
        "seeded id",
    );
    let tid = TorrentId(seeded_id_u64);
    must(
        daemon.session().recheck_torrent(tid).await,
        "recheck seeded",
    );
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut ok = false;
    for _ in 0..80 {
        if let Some(snap) = daemon.session().torrent_status(tid).await
            && snap.is_finished
            && snap.num_have == snap.num_pieces
            && snap.left_bytes == 0
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        ok,
        "published --seed torrent did not finish recheck at 100%"
    );

    let _ = daemon.shutdown().await;
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn publish_cli_strips_passkeyed_tracker_and_web_seed_from_magnet_uri() {
    let root = make_temp_dir("publish-m17-redact");
    let src_file = root.join("sample.bin");
    let out_torrent = root.join("sample.torrent");
    std::fs::write(&src_file, vec![0x4B_u8; 32 * 1024])
        .unwrap_or_else(|e| panic!("write sample.bin: {e}"));

    let parsed = must(
        parse_cli_args([
            "publish",
            &src_file.to_string_lossy(),
            "-o",
            &out_torrent.to_string_lossy(),
            "--tracker",
            "https://priv.example/announce?passkey=secret_tr_pass_42",
            "--tracker",
            "https://pub.example/announce",
            "--web-seed",
            "https://cdn.example/sample.bin?token=secret_ws_tok_99",
            "--web-seed",
            "https://mirror.example/sample.bin",
        ]),
        "parse publish args",
    );
    let CliCommand::Publish(ref args) = parsed.command else {
        panic!("expected Publish command");
    };
    let out = must(execute_publish_cli(args, None).await, "execute publish");
    let magnet = out
        .json
        .get("magnet_uri")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert!(
        !magnet.contains("secret_tr_pass_42") && !magnet.contains("secret_ws_tok_99"),
        "publish magnet_uri must strip passkeyed tr=/ws=: {magnet}"
    );
    assert!(
        magnet.contains("pub.example") && magnet.contains("mirror.example"),
        "publish magnet_uri should preserve non-passkeyed tr=/ws=: {magnet}"
    );

    let _ = std::fs::remove_dir_all(root);
}
