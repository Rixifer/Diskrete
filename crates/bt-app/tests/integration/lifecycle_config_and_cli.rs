//! End-to-end tests for `[lifecycle]` TOML configuration, `DaemonInstance` boot
//! persistence, and `diskrete-ctl lifecycle` CLI execution (`bt-app`).

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use bt_api::ControlClient;
use bt_app::{
    DaemonInstance, DeclarativeConfig, execute_cli, parse_cli_args, parse_daemon_args_from,
};
use bt_core::SwarmDisk;
use bt_disk::{BtDiskEngine, DiskConfig, OsCacheMode, OsStorageBackend};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock};
use bt_state::{EphemeralStateStore, StateStore};
use bt_sys::ipc::LocalIpcEndpoint;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let dir =
            std::env::temp_dir().join(format!("bt_lc_cli_{tag}_{:08x}", u32::from_le_bytes(raw)));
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
            let name = format!(r"\\.\pipe\bt-lc-cli-{:08x}", u32::from_le_bytes(raw));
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

#[tokio::test]
async fn lifecycle_toml_daemon_boot_and_cli_roundtrip() {
    let tmp = TempDir::new("e2e");
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("downloads");
    let config_path = tmp.0.join("diskrete.toml");
    std::fs::create_dir_all(&save_root).unwrap_or_else(|e| panic!("mkdir save root: {e}"));

    let toml_src = format!(
        "[daemon]\ndata_dir = \"{}\"\napproved_save_roots = [\"{}\"]\n\n[lifecycle]\nenabled = true\nmin_free_bytes = 1024\nresume_free_bytes = 4096\nunregistered_tag = \"  unreg-q  \"\nunregistered_grace_secs = 45\n",
        data_dir.display().to_string().replace('\\', "\\\\"),
        save_root.display().to_string().replace('\\', "\\\\"),
    );
    let parsed = DeclarativeConfig::from_toml_str(&toml_src)
        .unwrap_or_else(|e| panic!("parse lifecycle toml failed: {e}"));
    assert_eq!(
        parsed.lifecycle.unregistered_tag.as_deref(),
        Some("unreg-q")
    );
    parsed
        .write_to_file(&config_path)
        .unwrap_or_else(|e| panic!("write config failed: {e}"));

    let reparsed = DeclarativeConfig::from_toml_str(&parsed.to_toml_string())
        .unwrap_or_else(|e| panic!("reparse lifecycle toml failed: {e}"));
    assert_eq!(reparsed.lifecycle, parsed.lifecycle);

    let ipc = tmp.ipc_endpoint();
    let daemon_cfg = parse_daemon_args_from([
        "--config",
        &config_path.display().to_string(),
        "--ipc",
        &ipc.to_string(),
    ])
    .unwrap_or_else(|e| panic!("parse_daemon_args_from failed: {e}"));
    assert_eq!(daemon_cfg.lifecycle, parsed.lifecycle);

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xC0F6_0010);
    harness.add_interface("eth0", vec![IpAddr::V4(Ipv4Addr::new(10, 66, 0, 3))]);
    let empty_tls =
        StrictTlsConfig::with_custom_roots(Vec::new()).unwrap_or_else(|e| panic!("empty tls: {e}"));
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        empty_tls,
    ));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let disk: Arc<dyn SwarmDisk> = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(OsStorageBackend::new(16, OsCacheMode::Auto, false)),
        Arc::clone(&clock_dyn),
    ));
    let state = Arc::new(
        EphemeralStateStore::new().unwrap_or_else(|e| panic!("ephemeral state failed: {e}")),
    );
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

    let client = ControlClient::for_local_ipc(daemon.local_ipc_endpoint().clone());

    let cmd_status = parse_cli_args(["lifecycle", "status"])
        .unwrap_or_else(|e| panic!("parse status failed: {e}"));
    let out_status = execute_cli(&client, &cmd_status.command)
        .await
        .unwrap_or_else(|e| panic!("exec status failed: {e}"));
    let cfg_json = out_status
        .json
        .get("config")
        .unwrap_or_else(|| panic!("missing config in status json"));
    assert_eq!(
        cfg_json.get("min_free_bytes").and_then(|v| v.as_u64()),
        Some(1024)
    );
    assert_eq!(
        cfg_json.get("unregistered_tag").and_then(|v| v.as_str()),
        Some("unreg-q")
    );

    let cmd_set = parse_cli_args([
        "lifecycle",
        "set",
        "--min-free-bytes",
        "2048",
        "--resume-free-bytes",
        "8192",
    ])
    .unwrap_or_else(|e| panic!("parse set failed: {e}"));
    let out_set = execute_cli(&client, &cmd_set.command)
        .await
        .unwrap_or_else(|e| panic!("exec set failed: {e}"));
    let set_cfg = out_set
        .json
        .get("config")
        .unwrap_or_else(|| panic!("missing config in set json"));
    assert_eq!(
        set_cfg.get("min_free_bytes").and_then(|v| v.as_u64()),
        Some(2048)
    );
    assert_eq!(
        set_cfg.get("resume_free_bytes").and_then(|v| v.as_u64()),
        Some(8192)
    );

    let orphan_file = save_root.join("cli_orphan.bin");
    std::fs::write(&orphan_file, b"orphan-cli-bytes")
        .unwrap_or_else(|e| panic!("write orphan failed: {e}"));

    let cmd_scan = parse_cli_args(["lifecycle", "orphans", "scan"])
        .unwrap_or_else(|e| panic!("parse scan failed: {e}"));
    let out_scan = execute_cli(&client, &cmd_scan.command)
        .await
        .unwrap_or_else(|e| panic!("exec scan failed: {e}"));
    let token = out_scan
        .json
        .get("confirmation_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    assert!(!token.is_empty());
    assert_eq!(
        out_scan
            .json
            .get("entries")
            .and_then(|v| v.as_array())
            .map(Vec::len),
        Some(1)
    );

    let cmd_sweep = parse_cli_args(["lifecycle", "orphans", "sweep", "--confirm", &token])
        .unwrap_or_else(|e| panic!("parse sweep failed: {e}"));
    let out_sweep = execute_cli(&client, &cmd_sweep.command)
        .await
        .unwrap_or_else(|e| panic!("exec sweep failed: {e}"));
    assert_eq!(
        out_sweep.json.get("swept_count").and_then(|v| v.as_u64()),
        Some(1)
    );
    assert!(!orphan_file.exists());

    let _ = daemon.shutdown().await;
}
