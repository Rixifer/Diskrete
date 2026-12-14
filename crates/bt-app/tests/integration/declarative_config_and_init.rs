//! End-to-end tests for secret-free declarative `diskrete.toml`, guided headless `diskrete-ctl init`,
//! and vault-backed daemon authentication bootstrap.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use bt_api::ControlClient;
use bt_app::daemon::{VaultKeySources, resolve_or_init_vault_key_with};
use bt_app::{
    CliCommand, DaemonInstance, DeclarativeConfig, execute_init_cli, parse_cli_args,
    parse_daemon_args_from,
};
use bt_core::SwarmDisk;
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage as _};
use bt_state::{SqliteStateStore, StateStore, StateStoreConfig};
use bt_sys::ipc::LocalIpcEndpoint;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let dir =
            std::env::temp_dir().join(format!("bt_cfg_{tag}_{:08x}", u32::from_le_bytes(raw)));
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
            let name = format!(r"\\.\pipe\bt-cfg-{:08x}", u32::from_le_bytes(raw));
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

#[test]
fn declarative_config_rejects_inline_secrets_userinfo_and_unknown_keys() {
    for bad_toml in [
        "[daemon]\npassword = \"secret123\"\n",
        "[qbt_compat]\nqbt_password = \"arrsecret\"\n",
        "[lan_https]\ntoken = \"tok-abc\"\n",
        "[daemon]\napi_key = \"xyz\"\n",
        "[lan_https]\nbase_url = \"https://user:pass@nas.local:8443\"\n",
        "[network]\ndns_policy = \"bound_doh\"\ndns_endpoints = [\"https://u:p@dns.example/dns-query\"]\n",
        "[unknown_section]\nfoo = true\n",
        "[daemon]\nunknown_option = 42\n",
        "[lan_https]\ntls_cert_file = \"/etc/tls/cert.pem\"\n",
        "[lifecycle]\nmin_free_bytes = 2000\nresume_free_bytes = 1000\n",
        "[lifecycle]\nresume_free_bytes = 1000\n",
        "[lifecycle]\nunregistered_tag = \"bad,tag\"\n",
        "[lifecycle]\nunknown_key = true\n",
        "[updates]\nmanifest_url = \"http://203.0.113.1/release-manifest.json\"\n",
        "[updates]\nmanifest_url = \"https://127.0.0.1/release-manifest.json\"\n",
        "[updates]\nmanifest_url = \"https://user:pass@203.0.113.1/release-manifest.json\"\n",
        "[updates]\nunknown_key = true\n",
        "[[webhooks]]\nname = \"jf\"\ntemplate = \"jellyfin\"\nurl = \"http://192.168.1.5:8096?api_key=leak\"\nroute = \"lan_direct\"\nevents = [\"torrent_completed\"]\n",
    ] {
        assert!(
            DeclarativeConfig::from_toml_str(bad_toml).is_err(),
            "must reject invalid/secret-bearing config:\n{bad_toml}"
        );
    }

    let parsed_updates = DeclarativeConfig::from_toml_str(
        "[updates]\nauto_check_enabled = true\ncheck_interval_hours = 2\nmanifest_url = \"https://203.0.113.42/release-manifest.json\"\n",
    )
    .unwrap_or_else(|e| panic!("valid [updates] config must parse: {e}"));
    assert!(parsed_updates.updates.auto_check_enabled);
    assert_eq!(parsed_updates.updates.check_interval_hours, 6);
    assert_eq!(
        parsed_updates.updates.manifest_url.as_deref(),
        Some("https://203.0.113.42/release-manifest.json")
    );
}

#[tokio::test]
async fn diskrete_ctl_init_writes_secret_free_config_and_boots_vault_backed_daemon() {
    let tmp = TempDir::new("init");
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("downloads");
    let config_path = tmp.0.join("diskrete.toml");
    let remote_pw_file = tmp.0.join("remote.pw");
    let qbt_pw_file = tmp.0.join("qbt.pw");
    let webhook_secret_file = tmp.0.join("jelly.tok");
    let vault_pass_file = tmp.0.join("vault.pass");

    let remote_secret = "VaultAdminSecret-9911";
    let qbt_secret = "VaultArrSecret-7722";
    let jelly_secret = "VaultJellyToken-8833";
    let vault_pass = "MasterVaultPassphrase-4455";

    std::fs::create_dir_all(&save_root).unwrap_or_else(|e| panic!("mkdir save root: {e}"));
    std::fs::write(&remote_pw_file, remote_secret)
        .unwrap_or_else(|e| panic!("write remote pw: {e}"));
    std::fs::write(&qbt_pw_file, qbt_secret).unwrap_or_else(|e| panic!("write qbt pw: {e}"));
    std::fs::write(&webhook_secret_file, jelly_secret)
        .unwrap_or_else(|e| panic!("write hook tok: {e}"));
    std::fs::write(&vault_pass_file, vault_pass)
        .unwrap_or_else(|e| panic!("write vault pass: {e}"));

    let init_args = [
        "init".to_owned(),
        "--data-dir".to_owned(),
        data_dir.display().to_string(),
        "--config-out".to_owned(),
        config_path.display().to_string(),
        "--save-root".to_owned(),
        save_root.display().to_string(),
        "--compartment".to_owned(),
        "clearnet".to_owned(),
        "--remote-authority".to_owned(),
        "Tailscale=100.64.0.9:8443".to_owned(),
        "--enable-qbt-compat".to_owned(),
        "--qbt-username".to_owned(),
        "arrsvc".to_owned(),
        "--remote-password-file".to_owned(),
        remote_pw_file.display().to_string(),
        "--qbt-password-file".to_owned(),
        qbt_pw_file.display().to_string(),
        "--vault-passphrase-file".to_owned(),
        vault_pass_file.display().to_string(),
        "--webhook-secret".to_owned(),
        format!("jellyfin={}", webhook_secret_file.display()),
    ];

    let parsed_init = parse_cli_args(init_args.iter().cloned())
        .unwrap_or_else(|e| panic!("parse_cli_args init failed: {e}"));
    assert!(matches!(parsed_init.command, CliCommand::Init(_)));
    let CliCommand::Init(ref init_cfg) = parsed_init.command else {
        panic!("expected CliCommand::Init");
    };
    let out = execute_init_cli(init_cfg)
        .await
        .unwrap_or_else(|e| panic!("execute_init_cli failed: {e}"));
    assert!(out.human_text.contains("user:remote_password"));
    assert!(out.human_text.contains("user:qbt_password"));
    assert!(out.human_text.contains("user:jellyfin"));
    assert!(!out.human_text.contains(remote_secret));
    assert!(!out.human_text.contains(qbt_secret));
    assert!(!out.human_text.contains(jelly_secret));

    let toml_text =
        std::fs::read_to_string(&config_path).unwrap_or_else(|e| panic!("read diskrete.toml: {e}"));
    assert!(!toml_text.contains(remote_secret));
    assert!(!toml_text.contains(qbt_secret));
    assert!(!toml_text.contains(jelly_secret));
    assert!(!toml_text.contains(vault_pass));
    assert!(toml_text.contains("Tailscale=100.64.0.9:8443"));
    assert!(toml_text.contains("username = \"arrsvc\""));
    assert!(toml_text.contains("[lifecycle]"));
    assert!(toml_text.contains("# min_free_bytes ="));
    assert!(toml_text.contains("[updates]"));
    assert!(toml_text.contains("auto_check_enabled = false"));

    // Second `init` without --force must refuse to overwrite existing config.
    assert!(execute_init_cli(init_cfg).await.is_err());

    // Passing --force overwrites cleanly.
    let mut forced = (**init_cfg).clone();
    forced.force = true;
    assert!(execute_init_cli(&forced).await.is_ok());

    // Remove raw secret input files before booting the daemon to prove vault-backed startup.
    let _ = std::fs::remove_file(&remote_pw_file);
    let _ = std::fs::remove_file(&qbt_pw_file);
    let _ = std::fs::remove_file(&webhook_secret_file);

    let ipc = tmp.ipc_endpoint();
    let mut daemon_cfg = parse_daemon_args_from([
        "--config",
        &config_path.display().to_string(),
        "--vault-passphrase-file",
        &vault_pass_file.display().to_string(),
        "--ipc",
        &ipc.to_string(),
    ])
    .unwrap_or_else(|e| panic!("parse_daemon_args_from --config failed: {e}"));
    assert_eq!(daemon_cfg.data_dir, data_dir);
    assert!(daemon_cfg.enable_qbt_compat);
    assert_eq!(daemon_cfg.qbt_username.as_deref(), Some("arrsvc"));
    assert_eq!(daemon_cfg.remote_authorities.len(), 1);
    daemon_cfg.require_local_ipc_auth = true;

    let vault_key = resolve_or_init_vault_key_with(
        &data_dir,
        &VaultKeySources {
            passphrase_file: Some(vault_pass_file.clone()),
            ..VaultKeySources::default()
        },
    )
    .unwrap_or_else(|e| panic!("resolve vault key: {e}"));
    let state = Arc::new(
        SqliteStateStore::open(StateStoreConfig::with_key(
            data_dir.join("state.db"),
            vault_key,
        ))
        .unwrap_or_else(|e| panic!("open state store: {e}")),
    );
    let stored_jelly = state
        .load_secret("user:jellyfin")
        .await
        .unwrap_or_else(|e| panic!("load webhook secret: {e}"));
    assert_eq!(stored_jelly.as_deref(), Some(jelly_secret.as_bytes()));

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xC0F6_0001);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2));
    harness.add_interface("eth0", vec![ip]);
    let empty_tls =
        StrictTlsConfig::with_custom_roots(Vec::new()).unwrap_or_else(|e| panic!("empty tls: {e}"));
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        empty_tls,
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xC0F6_0002);
    let save_root_s = save_root.to_string_lossy().into_owned();
    sim_disk.set_mounted(&save_root_s, true);
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let disk: Arc<dyn SwarmDisk> = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock_dyn),
    ));

    let daemon = DaemonInstance::start_with_backends(
        daemon_cfg,
        clock_dyn,
        transport,
        disk,
        state as Arc<dyn StateStore>,
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("DaemonInstance::start_with_backends failed: {e}"));

    let cli = ControlClient::for_local_ipc(daemon.local_ipc_endpoint().clone());

    // Authenticate `/api/v1/auth/login` using the vault-stored remote password.
    let v1_login = cli
        .raw_request(
            "POST",
            "/api/v1/auth/login",
            &[("Content-Type", "application/json")],
            Some(format!(r#"{{"password":"{remote_secret}"}}"#).as_bytes()),
        )
        .await
        .unwrap_or_else(|e| panic!("v1 login request failed: {e}"));
    assert_eq!(v1_login.status, 200);

    // Authenticate `/api/v2/auth/login` using the vault-stored qBt password + config username.
    let v2_login = cli
        .raw_request(
            "POST",
            "/api/v2/auth/login",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            Some(format!("username=arrsvc&password={qbt_secret}").as_bytes()),
        )
        .await
        .unwrap_or_else(|e| panic!("v2 login request failed: {e}"));
    assert_eq!(v2_login.status, 200);
    assert_eq!(String::from_utf8_lossy(&v2_login.body), "Ok.");

    let _ = daemon.shutdown().await;
}

#[test]
fn diskrete_ctl_init_rejects_reserved_webhook_secret_keys_and_trailing_typos() {
    let dir = TempDir::new("init_l26_reject");
    let secret_file = dir.0.join("hook.secret");
    std::fs::write(&secret_file, b"webhook-secret-123\n")
        .unwrap_or_else(|e| panic!("write secret: {e}"));

    for bad_key in [
        "remote_password",
        "qbt_password",
        "user:remote_password",
        "vault_canary:v1",
    ] {
        let arg = format!("{bad_key}={}", secret_file.display());
        let res = parse_cli_args([
            "init",
            "--data-dir",
            &dir.0.to_string_lossy(),
            "--webhook-secret",
            &arg,
        ]);
        assert!(
            res.is_err(),
            "expected init --webhook-secret to reject reserved key '{bad_key}'"
        );
    }

    assert!(
        parse_cli_args(["remove", "12", "--delete-file"]).is_err(),
        "typo --delete-file must be rejected"
    );
    assert!(
        parse_cli_args(["status", "--unexpected"]).is_err(),
        "unexpected trailing flag on status must be rejected"
    );
}
