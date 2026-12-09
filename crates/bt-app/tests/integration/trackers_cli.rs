//! End-to-end tests for `diskrete-ctl trackers` commands, `--passkey` argv ban,
//! `--passkey-file` rotation, `[[tracker_policies]]` TOML configuration, and encrypted
//! `SecretVault` persistence across daemon restart (`bt-app`).

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{AddTorrentRequest, ControlClient};
use bt_app::daemon::{VaultKeySources, resolve_or_init_vault_key_with};
use bt_app::{DaemonConfig, DaemonInstance, DeclarativeConfig, execute_cli, parse_cli_args};
use bt_core::{ShareLimitAction, ShareLimitMode, ShareLimitPolicy, SwarmDisk, TrackerDomainPolicy};
use bt_disk::{BtDiskEngine, DiskConfig, OsCacheMode, OsStorageBackend};
use bt_metainfo::{CreateTorrentOptions, TorrentVersion, create_torrent_from_path};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock};
use bt_state::{SqliteStateStore, StateStore, StateStoreConfig};

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

fn must_err<T, E>(res: Result<T, E>, msg: &str) -> E {
    match res {
        Ok(_) => panic!("expected error: {msg}"),
        Err(err) => err,
    }
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let mut raw = [0_u8; 4];
    must(getrandom::fill(&mut raw), "temp dir nonce");
    let id = u32::from_le_bytes(raw);
    let dir = std::env::temp_dir().join(format!("bt-trk-cli-{tag}-{id:08x}"));
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    dir
}

fn build_v1_private_torrent(root: &std::path::Path, tracker_url: &str) -> Vec<u8> {
    let src_dir = root.join("src");
    must(std::fs::create_dir_all(&src_dir), "mkdir src");
    let file_path = src_dir.join("track01.flac");
    must(
        std::fs::write(&file_path, vec![0x7E_u8; 32_768]),
        "write flac",
    );

    let opts = CreateTorrentOptions {
        version: TorrentVersion::V1,
        piece_length: Some(16_384),
        is_private: true,
        source: Some("RED".to_owned()),
        name_override: Some("LosslessAlbum".to_owned()),
        tracker_tiers: vec![vec![tracker_url.to_owned()]],
        use_default_excludes: false,
        hash_threads: Some(1),
        ..CreateTorrentOptions::default()
    };
    must(
        create_torrent_from_path(&file_path, &opts),
        "create torrent",
    )
    .torrent_bytes
}

#[test]
fn declarative_toml_roundtrips_tracker_policies_and_cli_rejects_passkey_argv() {
    let toml = r#"
[daemon]
listen_port = 51413

[[tracker_policies]]
domain = "*.Example.ORG"
max_ratio = 2.5
max_seeding_time_ms = 86400000
mode = "match_all"
action = "remove"
download_limit_bps = 1048576
upload_limit_bps = 524288
"#;

    let parsed = must(DeclarativeConfig::from_toml_str(toml), "parse toml");
    assert_eq!(parsed.tracker_policies.len(), 1);
    let pol = parsed
        .tracker_policies
        .first()
        .unwrap_or_else(|| unreachable!());
    assert_eq!(pol.domain, "*.example.org");
    assert_eq!(
        pol.share_limit,
        Some(ShareLimitPolicy {
            max_ratio: Some(2.5),
            max_seeding_time_ms: Some(86_400_000),
            max_inactive_seeding_time_ms: None,
            mode: ShareLimitMode::MatchAll,
            action: ShareLimitAction::Remove,
        })
    );
    assert_eq!(pol.download_limit_bps, Some(1_048_576));
    assert_eq!(pol.upload_limit_bps, Some(524_288));

    let rendered = parsed.to_toml_string();
    let reparsed = must(DeclarativeConfig::from_toml_str(&rendered), "reparse toml");
    assert_eq!(reparsed.tracker_policies, parsed.tracker_policies);

    for bad_args in [
        vec!["trackers", "rotate-passkey", "--passkey", "SECRET_LEAK"],
        vec!["trackers", "rotate-passkey", "--passkey=SECRET_LEAK"],
        vec!["trackers", "rotate-passkey", "--new-passkey", "SECRET_LEAK"],
        vec!["trackers", "rotate-passkey", "--new-passkey=SECRET_LEAK"],
    ] {
        let err = must_err(parse_cli_args(bad_args), "must reject raw passkey flag");
        let msg = err.to_string();
        assert!(
            !msg.contains("SECRET_LEAK"),
            "secret echoed in error: {msg}"
        );
        assert!(msg.contains("--passkey-file"), "missing guidance: {msg}");
    }
}

#[tokio::test]
async fn trackers_cli_rotates_passkeys_policies_and_persists_across_restart() {
    let root = make_temp_dir("persist");
    let data_dir = root.join("daemon");
    let save_root = root.join("downloads");
    must(std::fs::create_dir_all(&data_dir), "mkdir daemon");
    must(std::fs::create_dir_all(&save_root), "mkdir downloads");

    let old_passkey = "00112233445566778899aabbccddeeff";
    let new_passkey = "ffeeddccbbaa99887766554433221100";
    let passkey_file = root.join("new_passkey.txt");
    must(
        std::fs::write(&passkey_file, format!("{new_passkey}\n")),
        "write passkey",
    );

    let vault_pass_file = root.join("vault.pass");
    must(
        std::fs::write(&vault_pass_file, "trackers-cli-vault-passphrase"),
        "write vault pass",
    );
    let vkey = must(
        resolve_or_init_vault_key_with(
            &data_dir,
            &VaultKeySources {
                passphrase_file: Some(vault_pass_file),
                ..VaultKeySources::default()
            },
        ),
        "init vault key",
    );
    let db_path = data_dir.join("state.db");

    let t_bytes = build_v1_private_torrent(
        &root,
        &format!("https://alpha.priv.example/{old_passkey}/announce"),
    );

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4E01_0001);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 79, 0, 2));
    harness.add_interface("eth0", vec![ip]);
    let tls = must(StrictTlsConfig::with_custom_roots(Vec::new()), "tls");
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        tls,
    ));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let make_disk = || -> Arc<dyn SwarmDisk> {
        Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(OsStorageBackend::new(32, OsCacheMode::Auto, false)),
            Arc::clone(&clock_dyn),
        ))
    };

    // Boot #1 with initial policy on *.priv.example.
    let state1 = Arc::new(must(
        SqliteStateStore::open(StateStoreConfig::with_key(db_path.clone(), vkey.clone())),
        "open state 1",
    ));
    let daemon1 = must(
        DaemonInstance::start_with_backends(
            DaemonConfig {
                data_dir: data_dir.clone(),
                listen_port: 0,
                enable_dht: false,
                approved_save_roots: vec![save_root.clone()],
                tracker_policies: vec![TrackerDomainPolicy {
                    domain: "*.priv.example".to_owned(),
                    share_limit: None,
                    download_limit_bps: Some(131_072),
                    upload_limit_bps: Some(65_536),
                }],
                ..DaemonConfig::default()
            },
            Arc::clone(&clock_dyn),
            Arc::clone(&transport),
            make_disk(),
            Arc::clone(&state1) as Arc<dyn StateStore>,
            None,
        )
        .await,
        "start daemon 1",
    );
    let ctl1 = ControlClient::for_local_ipc(daemon1.local_ipc_endpoint().clone());

    let added = must(
        ctl1.add_torrent(&AddTorrentRequest {
            id: None,
            magnet: None,
            torrent_base64: Some(STANDARD.encode(&t_bytes)),
            save_path: save_root.to_string_lossy().into_owned(),
            initial_peers: Vec::new(),
            sequential: None,
            paused: Some(true),
            pause_on_metadata: None,
        })
        .await,
        "add torrent",
    );

    // 1. CLI list summary.
    let list_cmd = must(parse_cli_args(["trackers", "list"]), "parse list");
    let list_out = must(execute_cli(&ctl1, &list_cmd.command).await, "exec list");
    assert!(list_out.human_text.contains("alpha.priv.example"));

    // 2. Dry-run swap leaves alpha.priv.example untouched.
    let swap_dry = must(
        parse_cli_args([
            "trackers",
            "swap-domain",
            "--from",
            "alpha.priv.example",
            "--to",
            "beta.priv.example",
            "--dry-run",
        ]),
        "parse swap dry",
    );
    let dry_out = must(execute_cli(&ctl1, &swap_dry.command).await, "exec swap dry");
    assert!(dry_out.human_text.contains("dry_run=true"));
    assert_eq!(
        must(ctl1.torrent_trackers(added.id).await, "still alpha")
            .primary_domain
            .as_deref(),
        Some("alpha.priv.example")
    );

    // 3. Live swap + passkey rotation via `--passkey-file`.
    let swap_live = must(
        parse_cli_args([
            "trackers",
            "swap-domain",
            "--from",
            "alpha.priv.example",
            "--to",
            "beta.priv.example",
        ]),
        "parse swap live",
    );
    let _ = must(
        execute_cli(&ctl1, &swap_live.command).await,
        "exec swap live",
    );

    let rot_cmd = must(
        parse_cli_args([
            "trackers",
            "rotate-passkey",
            "--passkey-file",
            &passkey_file.to_string_lossy(),
            "--domain",
            "beta.priv.example",
        ]),
        "parse rotate",
    );
    let rot_out = must(execute_cli(&ctl1, &rot_cmd.command).await, "exec rotate");
    assert!(rot_out.human_text.contains("updated=1"));
    let rot_json_str = must(serde_json::to_string(&rot_out.json), "rot json");
    assert!(!rot_out.human_text.contains(old_passkey));
    assert!(!rot_out.human_text.contains(new_passkey));
    assert!(!rot_json_str.contains(old_passkey));
    assert!(!rot_json_str.contains(new_passkey));
    assert!(rot_json_str.contains("https://beta.priv.example/<redacted>/announce"));

    // 4. Policy CLI set -> list -> remove + set final persisted policy.
    let set_cmd = must(
        parse_cli_args([
            "trackers",
            "policies",
            "set",
            "--domain",
            "beta.priv.example",
            "--max-ratio",
            "3.0",
            "--ul-limit-kib",
            "256",
            "--apply-existing",
        ]),
        "parse policy set",
    );
    let set_out = must(
        execute_cli(&ctl1, &set_cmd.command).await,
        "exec policy set",
    );
    assert!(set_out.human_text.contains("applied_torrents=1"));

    let list_pol_cmd = must(
        parse_cli_args(["trackers", "policies", "list"]),
        "parse pol list",
    );
    let list_pol_out = must(
        execute_cli(&ctl1, &list_pol_cmd.command).await,
        "exec pol list",
    );
    assert!(list_pol_out.human_text.contains("beta.priv.example"));

    let _ = daemon1.shutdown().await;

    // 5. Boot #2 on same SQLite + SecretVault: both swapped domain AND persisted policy survive.
    let state2 = Arc::new(must(
        SqliteStateStore::open(StateStoreConfig::with_key(db_path, vkey)),
        "open state 2",
    ));
    let disk2 = make_disk();
    let daemon2 = must(
        DaemonInstance::start_with_backends(
            DaemonConfig {
                data_dir: data_dir.clone(),
                listen_port: 0,
                enable_dht: false,
                approved_save_roots: vec![save_root],
                ..DaemonConfig::default()
            },
            clock_dyn,
            transport,
            disk2,
            state2,
            None,
        )
        .await,
        "start daemon 2",
    );
    let ctl2 = ControlClient::for_local_ipc(daemon2.local_ipc_endpoint().clone());

    let restored = must(ctl2.torrent_trackers(added.id).await, "restored trackers");
    assert_eq!(
        restored.primary_domain.as_deref(),
        Some("beta.priv.example")
    );
    assert_eq!(
        restored.trackers.first().map(|t| t.url.as_str()),
        Some("https://beta.priv.example/<redacted>/announce")
    );

    let restored_pols = must(ctl2.list_tracker_policies().await, "restored policies");
    assert!(
        restored_pols
            .policies
            .iter()
            .any(|p| p.domain == "beta.priv.example" && p.upload_limit_bps == Some(256 * 1024))
    );

    // Also test CLI policies remove on live restarted daemon.
    let rem_pol_cmd = must(
        parse_cli_args([
            "trackers",
            "policies",
            "remove",
            "--domain",
            "beta.priv.example",
        ]),
        "parse pol remove",
    );
    let _ = must(
        execute_cli(&ctl2, &rem_pol_cmd.command).await,
        "exec pol remove",
    );
    let after_rem = must(ctl2.list_tracker_policies().await, "after remove");
    assert!(
        !after_rem
            .policies
            .iter()
            .any(|p| p.domain == "beta.priv.example")
    );

    let _ = daemon2.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}
