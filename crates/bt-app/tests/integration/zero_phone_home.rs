//! Zero-Phone-Home Telemetry & Clean Startup Audit (`bt-app`):
//! Proves clean startup of both headless `diskreted` (`DaemonInstance`) and Tauri
//! `DesktopBridgeHandler` with 0 torrents executes strictly:
//! - `0` outbound TCP connects
//! - `0` outbound UDP packets
//! - `0` DNS lookups
//!
//! across startup, status/delta-sync inspection, and idle dwell windows.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(windows)]
use std::time::{SystemTime, UNIX_EPOCH};

use bt_app::{
    DaemonConfig, DaemonInstance, DesktopBridgeHandler, DesktopBridgeMethod, DesktopBridgeRequest,
    DesktopShellConfig, TrayMenuAction, default_session_config,
};
use bt_core::SwarmDisk;
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsError, DnsPolicy, DnsResolver, NetError,
    NetTransport, SimNetHarness, SimNetTransport, StrictTlsConfig, TargetEndpoint,
    TransportDatagram, TransportListener, TransportStream,
};
use bt_sim::{BoxFuture, Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage as _};
use bt_state::EphemeralStateStore;
use bt_sys::ipc::LocalIpcEndpoint;

#[derive(Default)]
struct NetworkActivityCounters {
    tcp_connects: AtomicUsize,
    udp_sends: AtomicUsize,
    dns_resolves: AtomicUsize,
}

struct SpyDnsResolver {
    inner: Arc<SimNetTransport>,
    counters: Arc<NetworkActivityCounters>,
}

impl DnsResolver for SpyDnsResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        family: AddressFamilyPolicy,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsError>> {
        self.counters.dns_resolves.fetch_add(1, Ordering::AcqRel);
        self.inner.dns().resolve(host, family)
    }
}

struct SpyDatagram {
    inner: Box<dyn TransportDatagram>,
    counters: Arc<NetworkActivityCounters>,
}

impl TransportDatagram for SpyDatagram {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a TargetEndpoint,
    ) -> BoxFuture<'a, Result<usize, NetError>> {
        self.counters.udp_sends.fetch_add(1, Ordering::AcqRel);
        self.inner.send_to(buf, target)
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>> {
        self.inner.recv_from(buf)
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.inner.local_addr()
    }
}

struct SpyNetTransport {
    inner: Arc<SimNetTransport>,
    counters: Arc<NetworkActivityCounters>,
    dns: SpyDnsResolver,
}

impl SpyNetTransport {
    fn new(inner: SimNetTransport) -> (Arc<Self>, Arc<NetworkActivityCounters>) {
        let inner = Arc::new(inner);
        let counters = Arc::new(NetworkActivityCounters::default());
        let spy = Arc::new(Self {
            dns: SpyDnsResolver {
                inner: Arc::clone(&inner),
                counters: Arc::clone(&counters),
            },
            inner,
            counters: Arc::clone(&counters),
        });
        (spy, counters)
    }
}

impl NetTransport for SpyNetTransport {
    fn policy(&self) -> &CompartmentPolicy {
        self.inner.policy()
    }

    fn is_compartment_ready(&self) -> bool {
        self.inner.is_compartment_ready()
    }

    fn connect_tcp(
        &self,
        target: TargetEndpoint,
    ) -> BoxFuture<'_, Result<Box<dyn TransportStream>, NetError>> {
        self.counters.tcp_connects.fetch_add(1, Ordering::AcqRel);
        self.inner.connect_tcp(target)
    }

    fn listen_tcp(
        &self,
        bind_port: u16,
    ) -> BoxFuture<'_, Result<Box<dyn TransportListener>, NetError>> {
        self.inner.listen_tcp(bind_port)
    }

    fn bind_udp(
        &self,
        bind_port: u16,
    ) -> BoxFuture<'_, Result<Box<dyn TransportDatagram>, NetError>> {
        Box::pin(async move {
            let inner = self.inner.bind_udp(bind_port).await?;
            Ok(Box::new(SpyDatagram {
                inner,
                counters: Arc::clone(&self.counters),
            }) as Box<dyn TransportDatagram>)
        })
    }

    fn dns(&self) -> &dyn DnsResolver {
        &self.dns
    }
}

struct TempAppDir(PathBuf);

/// Short unique temp-dir name (`bt_np_` + 8 random hex chars). The daemon's Unix-domain socket
/// lives under this directory and macOS caps `sockaddr_un.sun_path` at 104 bytes while its
/// per-user `$TMPDIR` is already ~49 bytes long, so a pid + nanosecond-timestamp name overflowed
/// (see `unix_socket_paths_fit_macos_sun_path`).
fn temp_app_dir_name() -> String {
    let mut raw = [0_u8; 4];
    let _ = getrandom::fill(&mut raw);
    format!("bt_np_{:08x}", u32::from_le_bytes(raw))
}

impl TempAppDir {
    fn new(tag: &str) -> Self {
        let _ = tag;
        let dir = std::env::temp_dir().join(temp_app_dir_name());
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }

    fn ipc_endpoint(&self, tag: &str) -> LocalIpcEndpoint {
        #[cfg(unix)]
        {
            let _ = tag;
            LocalIpcEndpoint::from_data_dir(&self.0)
        }
        #[cfg(windows)]
        {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let name = format!(r"\\.\pipe\bt-nophone-{tag}-{}-{nonce}", std::process::id());
            LocalIpcEndpoint::from_raw(&name)
                .unwrap_or_else(|e| panic!("pipe endpoint failed: {e}"))
        }
    }
}

impl Drop for TempAppDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn empty_tls() -> StrictTlsConfig {
    StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("empty TLS init failed: {e}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn btd_and_desktop_bridge_zero_phone_home_on_clean_startup_and_idle() {
    // 1. Clean headless `diskreted` (`DaemonInstance`) startup with TCP+uTP+DHT enabled and 0 torrents.
    {
        let tmp = TempAppDir::new("diskreted");
        let save_root = tmp.0.join("downloads");
        let _ = std::fs::create_dir_all(&save_root);
        let data_dir = tmp.0.join("data");

        let harness = SimNetHarness::new(0x00F0_4E00);
        harness.add_interface("wan0", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]);
        let raw_transport = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "wan0",
            empty_tls(),
        );
        let (spy_transport, counters) = SpyNetTransport::new(raw_transport);

        let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
        let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x00F0_4ED1);
        sim_disk.set_mounted(&save_root.to_string_lossy(), true);
        let disk = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(SimStorageBackend::new(sim_disk)),
            Arc::clone(&clock),
        ));

        let cfg = DaemonConfig {
            data_dir,
            approved_save_roots: vec![save_root],
            session_config: default_session_config(),
            local_ipc: Some(tmp.ipc_endpoint("diskreted")),
            lan_https_bind_ip: None,
            lan_https_port: 0,
            lan_mdns_hostname: None,
            compartment_policy: CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            remote_password: None,
            allow_standard_remote_delete_files: false,
            trusted_proxy_cidrs: Vec::new(),
            trusted_proxy_header: bt_api::TrustedProxyHeader::None,
            base_url: None,
            snapshot_tick_ms: 50,
            listen_port: 0,
            enable_tcp_listener: true,
            enable_utp: true,
            enable_dht: true,
            vpn_nat_pmp_enabled: false,
            vpn_nat_pmp_gateway: None,
            debug_log_path: None,
            debug_log_stderr: false,
            vault_passphrase_file: None,
            ..DaemonConfig::default()
        };

        let daemon = DaemonInstance::start_with_backends(
            cfg,
            clock,
            spy_transport,
            disk as Arc<dyn SwarmDisk>,
            Arc::new(EphemeralStateStore::new_locked()),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("diskreted start failed: {e}"));

        // Dwell idle for 500 ms across multiple snapshot ticks.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(daemon.lan_listen_addr().is_none());

        let report = daemon.shutdown().await;
        assert!(report.within_3s_budget);

        assert_eq!(counters.tcp_connects.load(Ordering::Acquire), 0);
        assert_eq!(counters.udp_sends.load(Ordering::Acquire), 0);
        assert_eq!(counters.dns_resolves.load(Ordering::Acquire), 0);
        let if_stats = harness
            .interface_stats("wan0")
            .unwrap_or_else(|| panic!("missing wan0 interface stats"));
        assert_eq!(if_stats.tx_packets, 0);
        assert_eq!(if_stats.tx_bytes, 0);
        assert!(harness.dns_queries().is_empty());
    }

    // 2. Clean `DesktopBridgeHandler` startup + IPC queries + idle dwell with 0 torrents.
    {
        let tmp = TempAppDir::new("desktop");
        let save_root = tmp.0.join("downloads");
        let _ = std::fs::create_dir_all(&save_root);
        let data_dir = tmp.0.join("data");

        let harness = SimNetHarness::new(0x00F0_4E01);
        harness.add_interface("wan0", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))]);
        let raw_transport = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "wan0",
            empty_tls(),
        );
        let (spy_transport, counters) = SpyNetTransport::new(raw_transport);

        let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
        let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x00F0_4ED2);
        sim_disk.set_mounted(&save_root.to_string_lossy(), true);
        let disk = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(SimStorageBackend::new(sim_disk)),
            Arc::clone(&clock),
        ));

        let shell_cfg = DesktopShellConfig::embedded(DaemonConfig {
            data_dir,
            approved_save_roots: vec![save_root],
            session_config: default_session_config(),
            local_ipc: Some(tmp.ipc_endpoint("desktop")),
            lan_https_bind_ip: None,
            lan_https_port: 0,
            lan_mdns_hostname: None,
            compartment_policy: CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            remote_password: None,
            allow_standard_remote_delete_files: false,
            trusted_proxy_cidrs: Vec::new(),
            trusted_proxy_header: bt_api::TrustedProxyHeader::None,
            base_url: None,
            snapshot_tick_ms: 50,
            listen_port: 0,
            enable_tcp_listener: true,
            enable_utp: true,
            enable_dht: true,
            vpn_nat_pmp_enabled: false,
            vpn_nat_pmp_gateway: None,
            debug_log_path: None,
            debug_log_stderr: false,
            vault_passphrase_file: None,
            ..DaemonConfig::default()
        });

        let handler = DesktopBridgeHandler::start_embedded_with_backends(
            shell_cfg,
            clock,
            spy_transport,
            disk as Arc<dyn SwarmDisk>,
            Arc::new(EphemeralStateStore::new_locked()),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("desktop start failed: {e}"));

        let _env = handler.get_environment();
        let st = handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/status".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await
            .unwrap_or_else(|e| panic!("desktop GetStatus failed: {e}"));
        assert_eq!(st.status, 200);

        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let outcome = handler
            .handle_tray_action(TrayMenuAction::Quit)
            .await
            .unwrap_or_else(|e| panic!("desktop quit failed: {e}"));
        assert_eq!(outcome.within_3s_budget, Some(true));

        assert_eq!(counters.tcp_connects.load(Ordering::Acquire), 0);
        assert_eq!(counters.udp_sends.load(Ordering::Acquire), 0);
        assert_eq!(counters.dns_resolves.load(Ordering::Acquire), 0);
        let if_stats = harness
            .interface_stats("wan0")
            .unwrap_or_else(|| panic!("missing wan0 interface stats"));
        assert_eq!(if_stats.tx_packets, 0);
        assert_eq!(if_stats.tx_bytes, 0);
        assert!(harness.dns_queries().is_empty());
    }
}

/// macOS limits `sockaddr_un.sun_path` to 104 bytes and its per-user `$TMPDIR` is typically 49
/// bytes long, so every Unix-socket path these tests create must stay below 100 bytes there.
#[cfg(unix)]
#[test]
fn unix_socket_paths_fit_macos_sun_path() {
    // Shape of a real macOS `$TMPDIR`: 49 bytes including the trailing slash.
    let tmp_root = format!("/var/folders/zz/{}/T/", "z".repeat(30));
    assert_eq!(tmp_root.len(), 49);
    let dir = PathBuf::from(tmp_root).join(temp_app_dir_name());
    for ipc_dir in [dir.clone(), dir.join("data")] {
        let sock = LocalIpcEndpoint::from_data_dir(&ipc_dir).as_display_string();
        assert!(
            sock.len() < 100,
            "socket path '{sock}' is {} bytes; must stay below 100 for macOS sun_path",
            sock.len()
        );
    }
}
