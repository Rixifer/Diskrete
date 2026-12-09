//! Vault and secret-hygiene regressions (`bt-app`):
//! - Vault key resolution: injectable sources, keystore-unavailable fall-through, passphrase
//!   round trip, fail-closed on wrong passphrase, existing key material is never replaced.
//! - `vault_canary:v1`: a wrong / changed vault key fails start-up and never regenerates the
//!   pinned `lan_tls_identity:v1`; a corrupt identity record is an error, not a silent reset.
//! - Tracker passkeys / web-seed tokens never reach plaintext `state.db`; tiers and web seeds
//!   are restored from the info-hash-bound vault payload; stale / foreign / unreadable payloads
//!   are never applied to a torrent that reuses a numeric id.
//! - Secret-bearing argv flags are rejected in `--flag=value` form and unknown `--x=value`
//!   arguments are echoed by flag name only (both `diskreted` and `diskrete-ctl` parsers).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{AddTorrentRequest, ControlClient, RbacScope};
use bt_app::daemon::{
    VAULT_CANARY_SECRET_KEY, VaultKeySources, resolve_or_init_vault_key_with,
    verify_or_init_vault_canary,
};
use bt_app::{
    AppError, CliTargetOpts, DaemonConfig, DaemonInstance, build_client, parse_cli_args,
    parse_daemon_args_from,
};
use bt_bencode::BencodeValue;
use bt_core::swarm::TorrentSecretsRecord;
use bt_core::{SwarmDisk, TorrentExtrasRecord};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_metainfo::{InfoHashSet, InfoHashV1, TorrentId};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage};
use bt_state::{SqliteStateStore, StateStore, StateStoreConfig, VaultKey};
use bt_sys::LocalIpcEndpoint;
use sha1::{Digest as _, Sha1};

const PASSKEY: &str = "TESTPASSKEYq7w8e9r0t1";
const WS_TOKEN: &str = "TESTWSTOKENz2x3c4v5b6";
const LAN_TLS_SECRET: &str = "lan_tls_identity:v1";
const LAN_PORT: u16 = 8449;

struct TempDir(PathBuf);

impl TempDir {
    /// Short name: the Unix-domain socket below it must fit macOS's 104-byte `sun_path`.
    fn new() -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let dir = std::env::temp_dir().join(format!("bt_pv_{:08x}", u32::from_le_bytes(raw)));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("temp dir create failed: {e}"));
        Self(dir)
    }

    fn data_dir(&self) -> PathBuf {
        self.0.join("data")
    }

    fn save_root(&self) -> PathBuf {
        self.0.join("downloads")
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
            let name = format!(r"\\.\pipe\bt-app-pv-{:08x}", u32::from_le_bytes(raw));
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

fn key_a() -> VaultKey {
    VaultKey::from_bytes([0xA5_u8; 32])
}

fn key_b() -> VaultKey {
    VaultKey::from_bytes([0x5B_u8; 32])
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn write_file(path: &Path, content: &str) {
    std::fs::write(path, content)
        .unwrap_or_else(|e| panic!("write {} failed: {e}", path.display()));
}

fn open_store(tmp: &TempDir, key: &VaultKey) -> SqliteStateStore {
    let _ = std::fs::create_dir_all(tmp.data_dir());
    SqliteStateStore::open(StateStoreConfig::with_key(
        tmp.data_dir().join("state.db"),
        key.clone(),
    ))
    .unwrap_or_else(|e| panic!("sqlite open failed: {e}"))
}

fn empty_tls() -> StrictTlsConfig {
    StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("empty TLS init failed: {e}"))
}

/// Builds a one-piece torrent; `seed` makes the payload (and info-hash) unique.
fn build_torrent(
    name: &str,
    seed: u8,
    tracker_url: Option<&str>,
    web_seed_url: Option<&str>,
) -> Vec<u8> {
    let payload = vec![seed; 16 * 1024];
    let pieces = Sha1::digest(&payload).to_vec();
    let info = BencodeValue::Dict(BTreeMap::from([
        (
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(payload.len()).unwrap_or(0)),
        ),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        ),
        (b"piece length".to_vec(), BencodeValue::Int(16_384)),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]));
    let mut root: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    if let Some(url) = tracker_url {
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(url.as_bytes().to_vec()),
        );
    }
    if let Some(url) = web_seed_url {
        root.insert(
            b"url-list".to_vec(),
            BencodeValue::Bytes(url.as_bytes().to_vec()),
        );
    }
    root.insert(b"info".to_vec(), info);
    bt_bencode::encode_value(&BencodeValue::Dict(root))
}

struct BootOpts<'a> {
    key: &'a VaultKey,
    lan_ip: Option<IpAddr>,
    debug_log: Option<PathBuf>,
    seed: u64,
}

/// Boots a daemon on simulated network / disk backends with a real SQLite state store opened
/// with `opts.key` (exactly what `start_live` does after resolving the vault key).
async fn boot(
    tmp: &TempDir,
    ipc: &LocalIpcEndpoint,
    opts: BootOpts<'_>,
) -> Result<DaemonInstance, AppError> {
    let data_dir = tmp.data_dir();
    let save_root = tmp.save_root();
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&save_root);

    let harness = SimNetHarness::new(opts.seed);
    let iface_ip = opts
        .lan_ip
        .unwrap_or(IpAddr::V4(Ipv4Addr::new(192, 168, 7, 19)));
    harness.add_interface("lan0", vec![iface_ip]);
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let lan_listener = if opts.lan_ip.is_some() {
        Some(
            transport
                .listen_tcp(LAN_PORT)
                .await
                .unwrap_or_else(|e| panic!("lan listen failed: {e}")),
        )
    } else {
        None
    };

    let clock = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), opts.seed.wrapping_add(1));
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
    let state: Arc<dyn StateStore> = Arc::new(open_store(tmp, opts.key));

    let cfg = DaemonConfig {
        data_dir,
        approved_save_roots: vec![save_root],
        local_ipc: Some(ipc.clone()),
        lan_https_bind_ip: opts.lan_ip,
        lan_https_port: if opts.lan_ip.is_some() { LAN_PORT } else { 0 },
        lan_mdns_hostname: opts.lan_ip.map(|_| "diskrete-vault.local".to_owned()),
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        snapshot_tick_ms: 50,
        debug_log_path: opts.debug_log,
        ..DaemonConfig::default()
    };
    DaemonInstance::start_with_backends(
        cfg,
        clock,
        transport,
        disk as Arc<dyn SwarmDisk>,
        state,
        lan_listener,
    )
    .await
}

async fn boot_ok(tmp: &TempDir, ipc: &LocalIpcEndpoint, opts: BootOpts<'_>) -> DaemonInstance {
    boot(tmp, ipc, opts)
        .await
        .unwrap_or_else(|e| panic!("daemon start failed: {e}"))
}

fn ipc_client(ipc: &LocalIpcEndpoint) -> ControlClient {
    build_client(&CliTargetOpts {
        ipc_endpoint: Some(ipc.as_display_string()),
        ..CliTargetOpts::default()
    })
    .unwrap_or_else(|e| panic!("client build failed: {e}"))
}

async fn lan_spki_pin(ipc: &LocalIpcEndpoint) -> String {
    let qr = ipc_client(ipc)
        .create_pair_qr(Some(RbacScope::StandardRemote))
        .await
        .unwrap_or_else(|e| panic!("pair-qr failed: {e}"));
    let pin = qr
        .pairing_url
        .split("fp=")
        .nth(1)
        .and_then(|rest| rest.split(['#', '&']).next())
        .unwrap_or("")
        .to_owned();
    assert_eq!(pin.len(), 64, "pairing URL must carry the SPKI pin");
    pin
}

async fn add_torrent_file(ipc: &LocalIpcEndpoint, tmp: &TempDir, torrent: Vec<u8>) -> u64 {
    ipc_client(ipc)
        .add_torrent(&AddTorrentRequest {
            id: None,
            magnet: None,
            torrent_base64: Some(STANDARD.encode(torrent)),
            save_path: tmp.save_root().to_string_lossy().to_string(),
            sequential: Some(false),
            paused: Some(true),
            pause_on_metadata: None,
            initial_peers: Vec::new(),
        })
        .await
        .unwrap_or_else(|e| panic!("add torrent failed: {e}"))
        .id
}

async fn add_magnet(ipc: &LocalIpcEndpoint, tmp: &TempDir, uri: &str) -> u64 {
    ipc_client(ipc)
        .add_torrent(&AddTorrentRequest {
            id: None,
            magnet: Some(uri.to_owned()),
            torrent_base64: None,
            save_path: tmp.save_root().to_string_lossy().to_string(),
            sequential: Some(false),
            paused: Some(true),
            pause_on_metadata: None,
            initial_peers: Vec::new(),
        })
        .await
        .unwrap_or_else(|e| panic!("add magnet failed: {e}"))
        .id
}

/// Lets the shard's background sidecar writes land, then shuts the daemon down cleanly.
async fn settle_and_shutdown(daemon: DaemonInstance) {
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let report = daemon.shutdown().await;
    assert!(report.within_3s_budget);
}

async fn wait_for_log_line(log: &Path, needle: &str) -> String {
    let mut text = String::new();
    for _ in 0..200_u32 {
        text = std::fs::read_to_string(log).unwrap_or_default();
        if text.contains(needle) {
            return text;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("debug log never contained '{needle}', got:\n{text}");
}

async fn load_torrent_secret(store: &SqliteStateStore, id: u64) -> Option<Vec<u8>> {
    store
        .load_secret(&format!("torrent_trackers:{id}"))
        .await
        .unwrap_or_else(|e| panic!("load torrent secret failed: {e}"))
}

async fn load_extras(store: &SqliteStateStore, id: u64) -> TorrentExtrasRecord {
    let bytes = store
        .load_meta(&format!("torrent_extras:{id}"))
        .await
        .unwrap_or_else(|e| panic!("load extras failed: {e}"))
        .unwrap_or_else(|| panic!("torrent_extras:{id} missing"));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("decode extras failed: {e}"))
}

/// Asserts neither secret appears anywhere in the raw SQLite files (main DB, WAL, SHM).
fn assert_no_plaintext_secret_on_disk(tmp: &TempDir) {
    let mut scanned = 0_usize;
    for name in ["state.db", "state.db-wal", "state.db-shm"] {
        let Ok(bytes) = std::fs::read(tmp.data_dir().join(name)) else {
            continue;
        };
        scanned = scanned.saturating_add(1);
        for needle in [PASSKEY, WS_TOKEN] {
            assert!(
                !contains_bytes(&bytes, needle.as_bytes()),
                "'{needle}' MUST NOT appear in plaintext inside {name}"
            );
        }
    }
    assert!(scanned >= 1, "state.db must exist");
}

// ---------------------------------------------------------------------------------------------
// Item 1: vault key resolution
// ---------------------------------------------------------------------------------------------

fn no_keystore() -> VaultKeySources {
    VaultKeySources {
        disable_os_keystore: true,
        ..VaultKeySources::default()
    }
}

fn dir_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[test]
fn unavailable_keystore_without_any_source_is_a_descriptive_error() {
    let tmp = TempDir::new();
    let data_dir = tmp.data_dir();
    let Err(err) = resolve_or_init_vault_key_with(&data_dir, &no_keystore()) else {
        panic!("must not invent a vault key without a keystore or an explicit source");
    };
    let msg = err.to_string();
    for hint in [
        "OS keystore unavailable",
        "--vault-passphrase-file",
        "DISKRETE_VAULT_PASSPHRASE_FILE",
        "CREDENTIALS_DIRECTORY",
        "DISKRETE_ALLOW_UNPROTECTED_VAULT=1",
    ] {
        assert!(msg.contains(hint), "error must mention '{hint}': {msg}");
    }
    assert!(
        dir_entries(&data_dir).is_empty(),
        "no key material may be written on failure: {:?}",
        dir_entries(&data_dir)
    );
}

#[test]
fn unavailable_keystore_with_explicit_opt_in_uses_a_stable_unprotected_keyfile() {
    let tmp = TempDir::new();
    let data_dir = tmp.data_dir();
    let sources = VaultKeySources {
        allow_unprotected: true,
        ..no_keystore()
    };
    let first = resolve_or_init_vault_key_with(&data_dir, &sources)
        .unwrap_or_else(|e| panic!("opt-in unprotected vault failed: {e}"));
    assert!(data_dir.join("state.vault.unprotected.key").exists());
    assert!(!data_dir.join("vault.key.wrapped").exists());
    assert!(!data_dir.join("vault.key.argon2").exists());
    let second = resolve_or_init_vault_key_with(&data_dir, &sources)
        .unwrap_or_else(|e| panic!("second resolution failed: {e}"));
    assert_eq!(first.as_bytes(), second.as_bytes());

    // Existing key material wins even when an OS keystore would be usable ...
    let with_keystore = VaultKeySources {
        allow_unprotected: true,
        ..VaultKeySources::default()
    };
    let third = resolve_or_init_vault_key_with(&data_dir, &with_keystore)
        .unwrap_or_else(|e| panic!("third resolution failed: {e}"));
    assert_eq!(first.as_bytes(), third.as_bytes());
    assert!(!data_dir.join("vault.key.wrapped").exists());

    // ... and is never silently replaced when the opt-in is dropped.
    for sources in [VaultKeySources::default(), no_keystore()] {
        let Err(err) = resolve_or_init_vault_key_with(&data_dir, &sources) else {
            panic!("must refuse to mint a new key over an existing unprotected keyfile");
        };
        assert!(matches!(err, AppError::Vault(_)), "unexpected error: {err}");
    }
    assert!(!data_dir.join("vault.key.wrapped").exists());
}

#[test]
fn passphrase_file_round_trips_the_same_key_and_a_wrong_passphrase_fails_closed() {
    let tmp = TempDir::new();
    let data_dir = tmp.data_dir();
    let pass_file = tmp.0.join("vault.pass");
    write_file(&pass_file, "correct horse battery staple\r\n");
    let sources = VaultKeySources {
        passphrase_file: Some(pass_file.clone()),
        ..no_keystore()
    };

    let first = resolve_or_init_vault_key_with(&data_dir, &sources)
        .unwrap_or_else(|e| panic!("passphrase init failed: {e}"));
    let wrapped_path = data_dir.join("vault.key.argon2");
    let wrapped_before = std::fs::read(&wrapped_path)
        .unwrap_or_else(|e| panic!("passphrase-wrapped key file missing: {e}"));
    assert!(wrapped_before.starts_with(b"DKPWVLT1"));
    assert!(!contains_bytes(&wrapped_before, first.as_bytes()));
    assert!(!data_dir.join("vault.key.wrapped").exists());
    assert!(!data_dir.join("state.vault.unprotected.key").exists());
    assert_eq!(
        dir_entries(&data_dir),
        vec!["vault.key.argon2".to_owned()],
        "no temp file may be left behind by the atomic key-file write"
    );

    let second = resolve_or_init_vault_key_with(&data_dir, &sources)
        .unwrap_or_else(|e| panic!("passphrase unlock failed: {e}"));
    assert_eq!(first.as_bytes(), second.as_bytes());

    // Wrong passphrase: hard error, nothing rewritten, no new key generated.
    let wrong_file = tmp.0.join("wrong.pass");
    write_file(&wrong_file, "incorrect horse\n");
    let wrong = VaultKeySources {
        passphrase_file: Some(wrong_file),
        allow_unprotected: true,
        ..no_keystore()
    };
    assert!(
        resolve_or_init_vault_key_with(&data_dir, &wrong).is_err(),
        "a wrong passphrase must fail closed"
    );
    assert_eq!(
        std::fs::read(&wrapped_path).unwrap_or_default(),
        wrapped_before
    );
    assert_eq!(dir_entries(&data_dir), vec!["vault.key.argon2".to_owned()]);

    // Missing passphrase source: never fall through to a fresh OS-keystore / unprotected key.
    for sources in [
        VaultKeySources::default(),
        VaultKeySources {
            allow_unprotected: true,
            ..no_keystore()
        },
    ] {
        let Err(err) = resolve_or_init_vault_key_with(&data_dir, &sources) else {
            panic!("must refuse to mint a new key over a passphrase-wrapped one");
        };
        assert!(matches!(err, AppError::Vault(_)), "unexpected error: {err}");
        assert!(err.to_string().contains("--vault-passphrase-file"));
    }
    assert_eq!(dir_entries(&data_dir), vec!["vault.key.argon2".to_owned()]);

    // The right passphrase still unlocks the original key afterwards.
    let third = resolve_or_init_vault_key_with(&data_dir, &sources)
        .unwrap_or_else(|e| panic!("passphrase unlock after failures failed: {e}"));
    assert_eq!(first.as_bytes(), third.as_bytes());
}

#[test]
fn an_existing_wrapped_key_that_cannot_be_unwrapped_is_a_hard_error_never_a_new_key() {
    let tmp = TempDir::new();
    let data_dir = tmp.data_dir();
    std::fs::create_dir_all(&data_dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
    let wrapped_path = data_dir.join("vault.key.wrapped");
    let garbage = b"not a keystore blob".to_vec();
    std::fs::write(&wrapped_path, &garbage).unwrap_or_else(|e| panic!("write failed: {e}"));

    // Whatever the platform keystore says (unavailable on Linux / macOS CI, invalid data under
    // DPAPI), the existing wrapped key is authoritative: no fall-through to the opt-in.
    for sources in [
        VaultKeySources::default(),
        no_keystore(),
        VaultKeySources {
            allow_unprotected: true,
            ..no_keystore()
        },
    ] {
        assert!(
            resolve_or_init_vault_key_with(&data_dir, &sources).is_err(),
            "an undecryptable existing wrapped key must stay a hard error"
        );
    }
    assert_eq!(std::fs::read(&wrapped_path).unwrap_or_default(), garbage);
    assert_eq!(dir_entries(&data_dir), vec!["vault.key.wrapped".to_owned()]);

    // A passphrase must not mint a second key next to it either.
    let pass_file = tmp.0.join("vault.pass");
    write_file(&pass_file, "some passphrase\n");
    let Err(err) = resolve_or_init_vault_key_with(
        &data_dir,
        &VaultKeySources {
            passphrase_file: Some(pass_file),
            ..VaultKeySources::default()
        },
    ) else {
        panic!("a passphrase must not create a new key over an existing wrapped key");
    };
    assert!(matches!(err, AppError::Vault(_)), "unexpected error: {err}");
    assert_eq!(dir_entries(&data_dir), vec!["vault.key.wrapped".to_owned()]);
}

#[test]
fn systemd_credentials_directory_takes_precedence_over_the_passphrase_file() {
    let tmp = TempDir::new();
    let cred_dir = tmp.0.join("creds");
    std::fs::create_dir_all(&cred_dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
    let pass_file = tmp.0.join("vault.pass");
    write_file(&pass_file, "file passphrase\n");

    // 1. Raw 32-byte key (hex) credential.
    let data_raw = tmp.0.join("d_raw");
    write_file(&cred_dir.join("diskrete_vault_key"), &"ab".repeat(32));
    let sources = VaultKeySources {
        credentials_dir: Some(cred_dir.clone()),
        passphrase_file: Some(pass_file.clone()),
        ..no_keystore()
    };
    let key = resolve_or_init_vault_key_with(&data_raw, &sources)
        .unwrap_or_else(|e| panic!("credential raw key failed: {e}"));
    assert_eq!(key.as_bytes(), &[0xAB_u8; 32]);
    assert!(dir_entries(&data_raw).is_empty());

    // 2. Passphrase credential wins over the passphrase file.
    std::fs::remove_file(cred_dir.join("diskrete_vault_key"))
        .unwrap_or_else(|e| panic!("rm failed: {e}"));
    write_file(
        &cred_dir.join("diskrete_vault_passphrase"),
        "credential passphrase\n",
    );
    let data_pass = tmp.0.join("d_pass");
    let via_cred = resolve_or_init_vault_key_with(&data_pass, &sources)
        .unwrap_or_else(|e| panic!("credential passphrase failed: {e}"));
    let only_file = VaultKeySources {
        passphrase_file: Some(pass_file),
        ..no_keystore()
    };
    assert!(
        resolve_or_init_vault_key_with(&data_pass, &only_file).is_err(),
        "the vault was wrapped with the credential passphrase, not the file's"
    );
    let again = resolve_or_init_vault_key_with(&data_pass, &sources)
        .unwrap_or_else(|e| panic!("credential passphrase unlock failed: {e}"));
    assert_eq!(via_cred.as_bytes(), again.as_bytes());
}

#[test]
fn daemon_vault_passphrase_file_flag_is_parsed_and_inline_passphrases_are_rejected() {
    let cfg = parse_daemon_args_from(["--vault-passphrase-file", "/run/secrets/vault.pass"])
        .unwrap_or_else(|e| panic!("--vault-passphrase-file parse failed: {e}"));
    assert_eq!(
        cfg.vault_passphrase_file,
        Some(PathBuf::from("/run/secrets/vault.pass"))
    );
    assert_eq!(DaemonConfig::default().vault_passphrase_file, None);
    assert!(parse_daemon_args_from(["--vault-passphrase-file"]).is_err());
}

// ---------------------------------------------------------------------------------------------
// Item 6: argv secret echo
// ---------------------------------------------------------------------------------------------

#[test]
fn secret_flags_are_rejected_in_every_form_without_echoing_the_value() {
    let secret = "Sup3rS3cretArgvValue";

    let daemon_cases: [Vec<String>; 8] = [
        vec!["--password".to_owned(), secret.to_owned()],
        vec![format!("--password={secret}")],
        vec![format!("--token={secret}")],
        vec![format!("--bearer-token={secret}")],
        vec!["--vault-passphrase".to_owned(), secret.to_owned()],
        vec![format!("--vault-passphrase={secret}")],
        vec![format!("--passphrase={secret}")],
        vec![
            "--data-dir".to_owned(),
            "/tmp/d".to_owned(),
            format!("--password={secret}"),
        ],
    ];
    for args in daemon_cases {
        let shown = args.join(" ").replace(secret, "<secret>");
        let Err(err) = parse_daemon_args_from(args) else {
            panic!("diskreted must reject secret on argv: {shown}");
        };
        assert!(err.contains("rejected"), "{shown}: {err}");
        assert!(!err.contains(secret), "{shown}: error echoes the secret");
    }

    let cli_cases: [Vec<String>; 8] = [
        vec!["--token".to_owned(), secret.to_owned(), "status".to_owned()],
        vec![format!("--token={secret}"), "status".to_owned()],
        vec![format!("--bearer-token={secret}"), "status".to_owned()],
        vec![format!("--password={secret}"), "status".to_owned()],
        vec!["status".to_owned(), format!("--token={secret}")],
        vec!["list".to_owned(), format!("--token={secret}")],
        vec![
            "remove".to_owned(),
            "7".to_owned(),
            format!("--token={secret}"),
        ],
        vec![
            "--json".to_owned(),
            "pair-qr".to_owned(),
            format!("--passphrase={secret}"),
        ],
    ];
    for args in cli_cases {
        let shown = args.join(" ").replace(secret, "<secret>");
        let Err(err) = parse_cli_args(args) else {
            panic!("diskrete-ctl must reject secret on argv: {shown}");
        };
        let msg = err.to_string();
        assert!(msg.contains("rejected"), "{shown}: {msg}");
        assert!(!msg.contains(secret), "{shown}: error echoes the secret");
    }
}

#[test]
fn unknown_arguments_are_echoed_by_flag_name_only() {
    let secret = "Sup3rS3cretArgvValue";

    let Err(err) = parse_daemon_args_from([format!("--mystery-flag={secret}")]) else {
        panic!("unknown diskreted flag must be rejected");
    };
    assert!(err.contains("--mystery-flag"), "{err}");
    assert!(
        !err.contains(secret),
        "diskreted echoed an argv value: {err}"
    );

    let cli_cases: [Vec<String>; 8] = [
        vec![format!("--mystery-flag={secret}")],
        vec![format!("--mystery-flag={secret}"), "status".to_owned()],
        vec!["list".to_owned(), format!("--mystery-flag={secret}")],
        vec!["pair-qr".to_owned(), format!("--mystery-flag={secret}")],
        vec![
            "stream-url".to_owned(),
            "3".to_owned(),
            format!("--mystery-flag={secret}"),
        ],
        vec![
            "check-release".to_owned(),
            format!("--mystery-flag={secret}"),
        ],
        vec!["pause".to_owned(), format!("--id={secret}")],
        vec![
            "add".to_owned(),
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567".to_owned(),
            format!("https://tracker.private.test/announce?passkey={secret}"),
        ],
    ];
    for args in cli_cases {
        let shown = args.join(" ").replace(secret, "<secret>");
        let Err(err) = parse_cli_args(args) else {
            panic!("diskrete-ctl must reject: {shown}");
        };
        let msg = err.to_string();
        assert!(
            !msg.contains(secret),
            "{shown}: error echoes a value: {msg}"
        );
    }
    let Err(err) = parse_cli_args(["list".to_owned(), format!("--mystery-flag={secret}")]) else {
        panic!("unknown list flag must be rejected");
    };
    assert!(err.to_string().contains("--mystery-flag"), "{err}");
}

// ---------------------------------------------------------------------------------------------
// Item 4: vault canary + LAN TLS identity
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_canary_is_initialised_once_and_rejects_a_changed_key() {
    // Empty vault: the canary is simply written, then verified on every later open.
    let tmp = TempDir::new();
    {
        let store = open_store(&tmp, &key_a());
        verify_or_init_vault_canary(&store)
            .await
            .unwrap_or_else(|e| panic!("first canary init failed: {e}"));
        assert!(
            store
                .load_secret(VAULT_CANARY_SECRET_KEY)
                .await
                .unwrap_or_else(|e| panic!("canary load failed: {e}"))
                .is_some()
        );
        verify_or_init_vault_canary(&store)
            .await
            .unwrap_or_else(|e| panic!("canary re-verify failed: {e}"));
    }
    assert_eq!(VAULT_CANARY_SECRET_KEY, "vault_canary:v1");
    {
        let store = open_store(&tmp, &key_b());
        let Err(err) = verify_or_init_vault_canary(&store).await else {
            panic!("a changed vault key must fail the canary check");
        };
        assert!(matches!(err, AppError::Vault(_)), "unexpected error: {err}");
    }
    {
        let store = open_store(&tmp, &key_a());
        verify_or_init_vault_canary(&store)
            .await
            .unwrap_or_else(|e| panic!("canary must still verify with the original key: {e}"));
    }

    // Migration of a pre-canary database that already holds secrets: a wrong key must be
    // detected (and must not get its own canary written); the right key gets the canary.
    let legacy = TempDir::new();
    {
        let store = open_store(&legacy, &key_a());
        store
            .store_secret("rss.cookie", b"pre-canary secret")
            .await
            .unwrap_or_else(|e| panic!("seed secret failed: {e}"));
    }
    {
        let store = open_store(&legacy, &key_b());
        let Err(err) = verify_or_init_vault_canary(&store).await else {
            panic!("a wrong key must be detected on a pre-canary database with secrets");
        };
        assert!(matches!(err, AppError::Vault(_)), "unexpected error: {err}");
        let names = store
            .list_secret_keys()
            .await
            .unwrap_or_else(|e| panic!("list failed: {e}"));
        assert_eq!(names, vec!["rss.cookie".to_owned()]);
    }
    {
        let store = open_store(&legacy, &key_a());
        verify_or_init_vault_canary(&store)
            .await
            .unwrap_or_else(|e| panic!("migration with the right key failed: {e}"));
        let names = store
            .list_secret_keys()
            .await
            .unwrap_or_else(|e| panic!("list failed: {e}"));
        assert!(names.iter().any(|n| n == VAULT_CANARY_SECRET_KEY));
        assert_eq!(
            store
                .load_secret("rss.cookie")
                .await
                .unwrap_or_else(|e| panic!("load failed: {e}"))
                .as_deref(),
            Some(b"pre-canary secret".as_slice())
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changed_vault_key_fails_startup_and_never_regenerates_the_lan_tls_identity() {
    let tmp = TempDir::new();
    let ipc = tmp.ipc_endpoint();
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 91));

    // Boot #1 (key A): no identity stored yet (`Ok(None)`) => one is generated and persisted.
    let daemon = boot_ok(
        &tmp,
        &ipc,
        BootOpts {
            key: &key_a(),
            lan_ip: Some(lan_ip),
            debug_log: None,
            seed: 0x0219_1001,
        },
    )
    .await;
    let pin_1 = lan_spki_pin(&ipc).await;
    settle_and_shutdown(daemon).await;

    let identity_before = {
        let store = open_store(&tmp, &key_a());
        assert!(
            store
                .load_secret(VAULT_CANARY_SECRET_KEY)
                .await
                .unwrap_or_else(|e| panic!("canary load failed: {e}"))
                .is_some(),
            "first start must write the vault canary"
        );
        store
            .load_secret(LAN_TLS_SECRET)
            .await
            .unwrap_or_else(|e| panic!("identity load failed: {e}"))
            .unwrap_or_else(|| panic!("LAN TLS identity must be persisted on first start"))
    };

    // Boot #2 with a different key: start-up must fail closed with a clear error ...
    match boot(
        &tmp,
        &ipc,
        BootOpts {
            key: &key_b(),
            lan_ip: Some(lan_ip),
            debug_log: None,
            seed: 0x0219_1002,
        },
    )
    .await
    {
        Ok(daemon) => {
            let _ = daemon.shutdown().await;
            panic!("daemon must refuse to start with a changed vault key");
        }
        Err(err) => {
            assert!(matches!(err, AppError::Vault(_)), "unexpected error: {err}");
            assert!(
                err.to_string().contains("vault key does not match"),
                "error must explain the key mismatch: {err}"
            );
        }
    }

    // ... and must not have touched the identity paired remotes have pinned.
    {
        let store = open_store(&tmp, &key_a());
        let identity_after = store
            .load_secret(LAN_TLS_SECRET)
            .await
            .unwrap_or_else(|e| panic!("identity must still decrypt with key A: {e}"))
            .unwrap_or_else(|| panic!("identity row vanished"));
        assert_eq!(
            identity_after, identity_before,
            "lan_tls_identity:v1 must be unchanged after a failed wrong-key start"
        );
    }

    // Boot #3 with the original key: same identity, same pin (stable across restarts).
    let daemon = boot_ok(
        &tmp,
        &ipc,
        BootOpts {
            key: &key_a(),
            lan_ip: Some(lan_ip),
            debug_log: None,
            seed: 0x0219_1003,
        },
    )
    .await;
    let pin_3 = lan_spki_pin(&ipc).await;
    assert_eq!(pin_3, pin_1, "persisted LAN TLS SPKI pin must be stable");
    settle_and_shutdown(daemon).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_lan_tls_identity_is_a_startup_error_not_a_silent_regeneration() {
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 92));
    let corrupt_records: [&[u8]; 2] = [
        b"{ this is not a LAN TLS identity",
        // Well-formed JSON for the requested bind target whose DER payloads are garbage.
        br#"{"bind_ip":"192.168.1.92","mdns_hostname":"diskrete-vault.local","cert_der_b64":"!!!","cert_pem":"","key_der_b64":"!!!"}"#,
    ];
    for (idx, corrupt) in corrupt_records.into_iter().enumerate() {
        let tmp = TempDir::new();
        let ipc = tmp.ipc_endpoint();
        {
            let store = open_store(&tmp, &key_a());
            store
                .store_secret(LAN_TLS_SECRET, corrupt)
                .await
                .unwrap_or_else(|e| panic!("seed corrupt identity failed: {e}"));
        }
        match boot(
            &tmp,
            &ipc,
            BootOpts {
                key: &key_a(),
                lan_ip: Some(lan_ip),
                debug_log: None,
                seed: 0x0219_2000_u64.wrapping_add(u64::try_from(idx).unwrap_or(0)),
            },
        )
        .await
        {
            Ok(daemon) => {
                let _ = daemon.shutdown().await;
                panic!("case {idx}: a corrupt LAN TLS identity must fail start-up");
            }
            Err(err) => {
                assert!(matches!(err, AppError::Vault(_)), "case {idx}: {err}");
                assert!(err.to_string().contains("corrupt"), "case {idx}: {err}");
            }
        }
        let store = open_store(&tmp, &key_a());
        assert_eq!(
            store
                .load_secret(LAN_TLS_SECRET)
                .await
                .unwrap_or_else(|e| panic!("identity load failed: {e}"))
                .as_deref(),
            Some(corrupt),
            "case {idx}: the corrupt record must not be overwritten"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Items 2 + 3: passkeys out of plaintext state, info-hash-bound restore, id reuse
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkeys_and_web_seed_tokens_never_hit_state_db_and_are_restored_from_the_vault() {
    let tmp = TempDir::new();
    let ipc = tmp.ipc_endpoint();
    let tracker = format!("https://tracker.private.test/announce?passkey={PASSKEY}");
    let web_seed = format!("https://ws.private.test/payload.bin?token={WS_TOKEN}");
    let magnet_uri = format!(
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=vault-magnet\
         &tr=https%3A%2F%2Ftracker.private.test%2Fannounce%3Fpasskey%3D{PASSKEY}\
         &ws=https%3A%2F%2Fws.private.test%2Ff.bin%3Ftoken%3D{WS_TOKEN}"
    );

    // Boot #1: add a .torrent (announce + url-list) and a magnet (tr= + ws=), both secret-bearing.
    let daemon = boot_ok(
        &tmp,
        &ipc,
        BootOpts {
            key: &key_a(),
            lan_ip: None,
            debug_log: None,
            seed: 0x0219_3001,
        },
    )
    .await;
    let file_id = add_torrent_file(
        &ipc,
        &tmp,
        build_torrent("vault-file.bin", 0x61, Some(&tracker), Some(&web_seed)),
    )
    .await;
    let magnet_id = add_magnet(&ipc, &tmp, &magnet_uri).await;
    assert_ne!(file_id, magnet_id);
    settle_and_shutdown(daemon).await;

    assert_no_plaintext_secret_on_disk(&tmp);
    let (file_secret_1, magnet_secret_1) = {
        let store = open_store(&tmp, &key_a());
        for id in [file_id, magnet_id] {
            let extras = load_extras(&store, id).await;
            assert!(
                extras.tracker_tiers.is_empty() && extras.web_seeds.is_empty(),
                "torrent_extras:{id} must hold no tracker tiers / web seeds in plaintext"
            );
            if let Some(uri) = extras.magnet_uri.as_deref() {
                assert!(
                    !uri.contains("tr=") && !uri.contains("ws="),
                    "persisted magnet must carry no tr= / ws= parameters: {uri}"
                );
            }
        }
        assert!(load_extras(&store, magnet_id).await.magnet_uri.is_some());
        let file_secret = load_torrent_secret(&store, file_id)
            .await
            .as_deref()
            .and_then(TorrentSecretsRecord::decode)
            .unwrap_or_else(|| panic!("bound vault payload missing for the .torrent"));
        let magnet_secret = load_torrent_secret(&store, magnet_id)
            .await
            .as_deref()
            .and_then(TorrentSecretsRecord::decode)
            .unwrap_or_else(|| panic!("bound vault payload missing for the magnet"));
        (file_secret, magnet_secret)
    };
    assert_eq!(file_secret_1.tracker_tiers, vec![vec![tracker.clone()]]);
    assert_eq!(file_secret_1.web_seeds, vec![web_seed.clone()]);
    assert_eq!(magnet_secret_1.tracker_tiers.len(), 1);
    assert!(
        magnet_secret_1
            .tracker_tiers
            .iter()
            .flatten()
            .any(|u| u.contains(PASSKEY))
    );
    assert!(
        magnet_secret_1
            .web_seeds
            .iter()
            .any(|u| u.contains(WS_TOKEN))
    );

    // Boot #2: tiers and web seeds are grafted back from the vault payload.
    let log = tmp.0.join("boot2.log");
    let daemon = boot_ok(
        &tmp,
        &ipc,
        BootOpts {
            key: &key_a(),
            lan_ip: None,
            debug_log: Some(log.clone()),
            seed: 0x0219_3002,
        },
    )
    .await;
    wait_for_log_line(
        &log,
        &format!("torrent added id={file_id} kind=metainfo private=false tiers=1 tracker_urls=1"),
    )
    .await;
    wait_for_log_line(
        &log,
        &format!("torrent added id={magnet_id} kind=magnet trackers=1"),
    )
    .await;
    for id in [file_id, magnet_id] {
        let snap = daemon
            .session()
            .torrent_status(TorrentId(id))
            .await
            .unwrap_or_else(|| panic!("torrent {id} missing after restart"));
        assert_eq!(snap.quarantine_reason, None);
    }
    // The clean shutdown rewrites every vault payload from the restored in-memory state, so an
    // identical payload afterwards proves tiers AND web seeds survived the restore.
    settle_and_shutdown(daemon).await;

    assert_no_plaintext_secret_on_disk(&tmp);
    let store = open_store(&tmp, &key_a());
    let file_secret_2 = load_torrent_secret(&store, file_id)
        .await
        .as_deref()
        .and_then(TorrentSecretsRecord::decode)
        .unwrap_or_else(|| panic!(".torrent vault payload missing after restart"));
    let magnet_secret_2 = load_torrent_secret(&store, magnet_id)
        .await
        .as_deref()
        .and_then(TorrentSecretsRecord::decode)
        .unwrap_or_else(|| panic!("magnet vault payload missing after restart"));
    assert_eq!(file_secret_2, file_secret_1);
    assert_eq!(magnet_secret_2, magnet_secret_1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reused_torrent_id_never_inherits_the_removed_private_torrents_trackers() {
    let tmp = TempDir::new();
    let ipc = tmp.ipc_endpoint();
    let tracker = format!("https://tracker.private.test/announce?passkey={PASSKEY}");

    // Boot #1: add private-tracker torrent A, then remove it.
    let daemon = boot_ok(
        &tmp,
        &ipc,
        BootOpts {
            key: &key_a(),
            lan_ip: None,
            debug_log: None,
            seed: 0x0219_4001,
        },
    )
    .await;
    let id_a = add_torrent_file(
        &ipc,
        &tmp,
        build_torrent("vault-private-a.bin", 0x71, Some(&tracker), None),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    {
        // While A exists its passkey tracker lives (only) in the vault.
        let store = open_store(&tmp, &key_a());
        let secret = load_torrent_secret(&store, id_a)
            .await
            .as_deref()
            .and_then(TorrentSecretsRecord::decode)
            .unwrap_or_else(|| panic!("A's bound vault payload missing"));
        assert_eq!(secret.tracker_tiers, vec![vec![tracker.clone()]]);
    }
    ipc_client(&ipc)
        .remove_torrent(id_a, false)
        .await
        .unwrap_or_else(|e| panic!("remove A failed: {e}"));
    settle_and_shutdown(daemon).await;
    {
        let store = open_store(&tmp, &key_a());
        assert_eq!(
            load_torrent_secret(&store, id_a).await,
            None,
            "removing A must delete A's tracker secret"
        );
    }

    // Boot #2 (ids restart per process): tracker-less torrent B reuses A's numeric id.
    let daemon = boot_ok(
        &tmp,
        &ipc,
        BootOpts {
            key: &key_a(),
            lan_ip: None,
            debug_log: None,
            seed: 0x0219_4002,
        },
    )
    .await;
    let id_b = add_torrent_file(
        &ipc,
        &tmp,
        build_torrent("vault-public-b.bin", 0x72, None, None),
    )
    .await;
    assert_eq!(id_b, id_a, "the numeric torrent id must be reused for B");
    settle_and_shutdown(daemon).await;

    assert_no_plaintext_secret_on_disk(&tmp);
    {
        let store = open_store(&tmp, &key_a());
        assert_eq!(load_torrent_secret(&store, id_b).await, None);
    }

    // Boot #3: B comes back with no trackers.
    let log = tmp.0.join("boot3.log");
    let daemon = boot_ok(
        &tmp,
        &ipc,
        BootOpts {
            key: &key_a(),
            lan_ip: None,
            debug_log: Some(log.clone()),
            seed: 0x0219_4003,
        },
    )
    .await;
    wait_for_log_line(
        &log,
        &format!("torrent added id={id_b} kind=metainfo private=false tiers=0 tracker_urls=0"),
    )
    .await;
    settle_and_shutdown(daemon).await;
    let store = open_store(&tmp, &key_a());
    assert_eq!(load_torrent_secret(&store, id_b).await, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_ignores_and_deletes_vault_payloads_not_bound_to_the_restored_torrent() {
    let tracker = format!("https://tracker.private.test/announce?passkey={PASSKEY}");
    // (a) a current payload bound to some other torrent's info-hash;
    // (b) a legacy unbound bare tier array with no info-hash binding.
    let foreign_bound = TorrentSecretsRecord::bound_to(
        &InfoHashSet::V1(InfoHashV1([0xEE; 20])),
        vec![vec![tracker.clone()]],
        vec![format!("https://ws.private.test/f.bin?token={WS_TOKEN}")],
    )
    .encode()
    .unwrap_or_else(|| panic!("encode failed"));
    let legacy_unbound = serde_json::to_vec(&vec![vec![tracker]])
        .unwrap_or_else(|e| panic!("legacy encode failed: {e}"));

    for (idx, stale_payload) in [foreign_bound, legacy_unbound].into_iter().enumerate() {
        let tmp = TempDir::new();
        let ipc = tmp.ipc_endpoint();
        let seed = 0x0219_5000_u64.wrapping_add(u64::try_from(idx).unwrap_or(0).wrapping_mul(16));

        // Boot #1: a tracker-less torrent B.
        let daemon = boot_ok(
            &tmp,
            &ipc,
            BootOpts {
                key: &key_a(),
                lan_ip: None,
                debug_log: None,
                seed,
            },
        )
        .await;
        let id_b = add_torrent_file(
            &ipc,
            &tmp,
            build_torrent("vault-public-b.bin", 0x81, None, None),
        )
        .await;
        settle_and_shutdown(daemon).await;

        // A stale secret under B's id, as an older build would have left behind.
        {
            let store = open_store(&tmp, &key_a());
            store
                .store_secret(&format!("torrent_trackers:{id_b}"), &stale_payload)
                .await
                .unwrap_or_else(|e| panic!("seed stale secret failed: {e}"));
        }

        // Boot #2: the stale payload must not be applied, and must be deleted.
        let log = tmp.0.join("boot2.log");
        let daemon = boot_ok(
            &tmp,
            &ipc,
            BootOpts {
                key: &key_a(),
                lan_ip: None,
                debug_log: Some(log.clone()),
                seed: seed.wrapping_add(1),
            },
        )
        .await;
        wait_for_log_line(
            &log,
            &format!("torrent added id={id_b} kind=metainfo private=false tiers=0 tracker_urls=0"),
        )
        .await;
        let snap = daemon
            .session()
            .torrent_status(TorrentId(id_b))
            .await
            .unwrap_or_else(|| panic!("case {idx}: torrent B missing after restart"));
        assert_eq!(snap.quarantine_reason, None, "case {idx}");
        settle_and_shutdown(daemon).await;

        let store = open_store(&tmp, &key_a());
        assert_eq!(
            load_torrent_secret(&store, id_b).await,
            None,
            "case {idx}: the stale payload must have been deleted"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreadable_torrent_secret_never_falls_back_to_plaintext_legacy_tiers() {
    let tmp = TempDir::new();
    let ipc = tmp.ipc_endpoint();

    // Boot #1: a tracker-less torrent (also initialises the vault canary under key A).
    let daemon = boot_ok(
        &tmp,
        &ipc,
        BootOpts {
            key: &key_a(),
            lan_ip: None,
            debug_log: None,
            seed: 0x0219_6001,
        },
    )
    .await;
    let id = add_torrent_file(
        &ipc,
        &tmp,
        build_torrent("vault-unreadable.bin", 0x91, None, None),
    )
    .await;
    settle_and_shutdown(daemon).await;

    // Plant legacy plaintext tiers in the extras record ...
    {
        let store = open_store(&tmp, &key_a());
        let mut extras = load_extras(&store, id).await;
        extras.tracker_tiers = vec![vec!["https://legacy.plain.test/announce".to_owned()]];
        extras.web_seeds = vec!["https://legacy.plain.test/ws.bin".to_owned()];
        let bytes = serde_json::to_vec(&extras).unwrap_or_else(|e| panic!("encode: {e}"));
        store
            .save_meta(&format!("torrent_extras:{id}"), &bytes)
            .await
            .unwrap_or_else(|e| panic!("save extras failed: {e}"));
    }
    // ... and a per-torrent secret row that key A cannot decrypt (written under another key).
    {
        let store = open_store(&tmp, &key_b());
        store
            .store_secret(
                &format!("torrent_trackers:{id}"),
                b"sealed with another key",
            )
            .await
            .unwrap_or_else(|e| panic!("seed undecryptable secret failed: {e}"));
    }

    // Boot #2 (key A, canary passes): the torrent is restored paused + flagged, with no
    // trackers from any source.
    let log = tmp.0.join("boot2.log");
    let daemon = boot_ok(
        &tmp,
        &ipc,
        BootOpts {
            key: &key_a(),
            lan_ip: None,
            debug_log: Some(log.clone()),
            seed: 0x0219_6002,
        },
    )
    .await;
    wait_for_log_line(
        &log,
        &format!("torrent added id={id} kind=metainfo private=false tiers=0 tracker_urls=0"),
    )
    .await;
    let snap = daemon
        .session()
        .torrent_status(TorrentId(id))
        .await
        .unwrap_or_else(|| panic!("torrent missing after restart"));
    assert!(
        snap.paused,
        "a torrent with an unreadable secret must stay paused"
    );
    assert!(
        snap.quarantine_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("VaultError:")),
        "expected a VaultError quarantine reason, got {:?}",
        snap.quarantine_reason
    );
    settle_and_shutdown(daemon).await;
}

/// macOS limits `sockaddr_un.sun_path` to 104 bytes and its per-user `$TMPDIR` is typically 49
/// bytes long, so every Unix-socket path these tests create must stay below 100 bytes there.
#[cfg(unix)]
#[test]
fn unix_socket_paths_fit_macos_sun_path() {
    let tmp_root = format!("/var/folders/zz/{}/T/", "z".repeat(30));
    assert_eq!(tmp_root.len(), 49);
    let dir = PathBuf::from(tmp_root).join("bt_pv_0123abcd");
    let sock = LocalIpcEndpoint::from_data_dir(&dir).as_display_string();
    assert!(sock.len() < 100, "socket path '{sock}' is too long");
}
