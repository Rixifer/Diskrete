//! Normalized OS network interface inventory, event-driven route/address
//! watchers, and fail-closed OS socket device binding primitives.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::net::{SocketAddrV4, SocketAddrV6};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::{AsRawSocket, RawSocket};
use std::sync::mpsc;
use std::time::Duration;

use crate::InterfaceIndex;

#[cfg(target_os = "linux")]
use crate::net_linux as platform;
#[cfg(target_os = "macos")]
use crate::net_macos as platform;
#[cfg(windows)]
use crate::net_windows as platform;

/// Address family selector when binding raw OS sockets to an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketFamily {
    Ipv4,
    Ipv6,
}

/// Normalized snapshot of a single OS network interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsInterfaceInfo {
    pub index: InterfaceIndex,
    pub name: String,
    pub is_up: bool,
    pub ipv4_addrs: Vec<Ipv4Addr>,
    pub ipv6_addrs: Vec<Ipv6Addr>,
    pub dns_servers: Vec<IpAddr>,
    /// Windows interface LUID (`NET_LUID.Value`) when available.
    pub os_luid: Option<u64>,
    /// Windows adapter GUID string when available.
    pub os_guid: Option<String>,
}

impl OsInterfaceInfo {
    /// Returns `true` if `ip` is one of the active unicast addresses on this interface.
    #[must_use]
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.ipv4_addrs.contains(&v4),
            IpAddr::V6(v6) => {
                if self.ipv6_addrs.contains(&v6) {
                    return true;
                }
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return self.ipv4_addrs.contains(&mapped);
                }
                false
            }
        }
    }

    /// Returns the first unicast IP matching `family`, preferring routable IPv6 addresses
    /// and never selecting link-local `fe80::/10` (which requires a non-zero `scope_id`).
    #[must_use]
    pub fn first_addr_for(&self, family: SocketFamily) -> Option<IpAddr> {
        match family {
            SocketFamily::Ipv4 => self.ipv4_addrs.first().copied().map(IpAddr::V4),
            SocketFamily::Ipv6 => {
                if let Some(&routable) = self.ipv6_addrs.iter().find(|ip| {
                    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_unicast_link_local()
                }) {
                    return Some(IpAddr::V6(routable));
                }
                self.ipv6_addrs
                    .iter()
                    .find(|ip| !ip.is_unspecified() && !ip.is_unicast_link_local())
                    .copied()
                    .map(IpAddr::V6)
            }
        }
    }
}

/// Event kind emitted by [`InterfaceWatcher`] when OS network topology changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterfaceEventKind {
    Added,
    Removed,
    Up,
    Down,
    AddressChanged,
    RouteChanged {
        index: Option<InterfaceIndex>,
        is_default_route: bool,
    },
    SnapshotRefresh,
    WatcherError,
}

/// Event emitted by [`InterfaceWatcher`] carrying the normalized interface snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsInterfaceEvent {
    pub kind: InterfaceEventKind,
    pub interface_name: Option<String>,
    pub index: Option<InterfaceIndex>,
    pub snapshot: Vec<OsInterfaceInfo>,
}

/// Event-driven OS network interface watcher.
pub struct InterfaceWatcher {
    rx: mpsc::Receiver<OsInterfaceEvent>,
    _platform: platform::PlatformWatcher,
}

impl InterfaceWatcher {
    /// Spawns the platform-native event-driven interface/address watcher.
    pub fn spawn() -> io::Result<Self> {
        let (tx, rx) = mpsc::channel();
        let platform_watcher = platform::PlatformWatcher::spawn(tx)?;
        Ok(Self {
            rx,
            _platform: platform_watcher,
        })
    }

    /// Non-blocking receive of the next interface change event.
    #[must_use]
    pub fn try_recv(&self) -> Option<OsInterfaceEvent> {
        self.rx.try_recv().ok()
    }

    /// Waits up to `timeout` for an interface change event.
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<OsInterfaceEvent, mpsc::RecvTimeoutError> {
        self.rx.recv_timeout(timeout)
    }

    /// Queries a fresh normalized OS interface snapshot immediately.
    pub fn snapshot(&self) -> io::Result<Vec<OsInterfaceInfo>> {
        list_network_interfaces()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use super::*;

    pub struct PlatformWatcher;

    impl PlatformWatcher {
        pub fn spawn(_tx: mpsc::Sender<OsInterfaceEvent>) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interface watcher unsupported on this target",
            ))
        }
    }

    pub fn list_network_interfaces() -> io::Result<Vec<OsInterfaceInfo>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface enumeration unsupported on this target",
        ))
    }

    pub fn if_nametoindex(_name: &str) -> io::Result<InterfaceIndex> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "if_nametoindex unsupported on this target",
        ))
    }
}

/// Enumerates all OS network interfaces and their active IPv4/IPv6 unicast addresses.
pub fn list_network_interfaces() -> io::Result<Vec<OsInterfaceInfo>> {
    platform::list_network_interfaces()
}

/// Looks up an interface by friendly/OS name (or Windows adapter GUID) from a live snapshot.
pub fn find_network_interface(name: &str) -> io::Result<Option<OsInterfaceInfo>> {
    let list = list_network_interfaces()?;
    if let Some(exact) = list.iter().find(|iface| iface.name == name) {
        return Ok(Some(exact.clone()));
    }
    if let Some(guid_match) = list
        .iter()
        .find(|iface| iface.os_guid.as_deref() == Some(name))
    {
        return Ok(Some(guid_match.clone()));
    }
    #[cfg(windows)]
    {
        if let Some(ci) = list
            .iter()
            .find(|iface| iface.name.eq_ignore_ascii_case(name))
        {
            return Ok(Some(ci.clone()));
        }
    }
    Ok(None)
}

/// Validates that a caller-supplied OS network interface name is non-empty,
/// non-whitespace, and contains no interior NUL bytes.
pub(crate) fn validate_interface_name(name: &str) -> io::Result<()> {
    if name.trim().is_empty() || name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "network interface name must be non-empty, non-whitespace, and free of NUL bytes",
        ));
    }
    Ok(())
}

/// Validates interface metadata before any OS device-binding FFI call (`index != 0` and valid name).
pub(crate) fn validate_interface_info(iface: &OsInterfaceInfo) -> io::Result<()> {
    if iface.index.0 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface '{}' has invalid index 0", iface.name),
        ));
    }
    validate_interface_name(&iface.name)
}

/// Resolves an OS interface name to its [`InterfaceIndex`].
pub fn if_nametoindex(name: &str) -> io::Result<InterfaceIndex> {
    validate_interface_name(name)?;
    platform::if_nametoindex(name)
}

/// Verifies `local` is a non-unspecified address belonging to `iface`.
pub fn verify_local_addr_on_interface(
    local: SocketAddr,
    iface: &OsInterfaceInfo,
) -> io::Result<SocketAddr> {
    let ip = local.ip();
    if ip.is_unspecified() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!(
                "socket local address {local} is unspecified; expected interface '{}'",
                iface.name
            ),
        ));
    }
    if !iface.contains_ip(ip) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "socket local address {local} does not belong to bound interface '{}' (v4={:?}, v6={:?})",
                iface.name, iface.ipv4_addrs, iface.ipv6_addrs
            ),
        ));
    }
    Ok(local)
}

/// Binds an unconnected raw Unix socket file descriptor to `iface` (fail-closed).
#[cfg(unix)]
pub fn bind_fd_to_interface(
    fd: RawFd,
    iface: &OsInterfaceInfo,
    family: SocketFamily,
) -> io::Result<()> {
    validate_interface_info(iface)?;
    if !iface.is_up {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("interface '{}' is down; refusing socket bind", iface.name),
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        platform::bind_fd_to_interface(fd, iface, family)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (fd, family);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "socket interface binding unsupported on this Unix target",
        ))
    }
}

/// Binds an unconnected Unix socket implementing [`AsRawFd`] to `iface` (fail-closed).
#[cfg(unix)]
pub fn bind_socket_to_interface<S: AsRawFd>(
    sock: &S,
    iface: &OsInterfaceInfo,
    family: SocketFamily,
) -> io::Result<()> {
    bind_fd_to_interface(sock.as_raw_fd(), iface, family)
}

/// Binds an unconnected Unix socket to `iface` and to `iface`'s local unicast IP at `port`.
#[cfg(unix)]
pub fn bind_socket_to_interface_source<S: AsRawFd>(
    sock: &S,
    iface: &OsInterfaceInfo,
    family: SocketFamily,
    port: u16,
) -> io::Result<SocketAddr> {
    let fd = sock.as_raw_fd();
    bind_fd_to_interface(fd, iface, family)?;
    let src_ip = iface.first_addr_for(family).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("interface '{}' has no address for {:?}", iface.name, family),
        )
    })?;
    let local = SocketAddr::new(src_ip, port);
    bind_fd_sockaddr(fd, local)?;
    socket_local_addr_fd(fd)
}

/// Reads the local bound [`SocketAddr`] of a Unix file descriptor via `getsockname()`.
#[cfg(unix)]
pub fn socket_local_addr_fd(fd: RawFd) -> io::Result<SocketAddr> {
    let mut storage: libc::sockaddr_storage =
        // SAFETY: `sockaddr_storage` is a C POD struct where all-zeroes is valid before `getsockname`.
        unsafe { core::mem::zeroed() };
    let mut len =
        libc::socklen_t::try_from(core::mem::size_of::<libc::sockaddr_storage>()).unwrap_or(128);
    // SAFETY: `fd` is a valid socket fd, `storage` has capacity `len` bytes, and `getsockname`
    // writes the actual sockaddr length into `len`.
    let rc = unsafe {
        libc::getsockname(
            fd,
            (&raw mut storage).cast::<libc::sockaddr>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    sockaddr_storage_to_addr(&storage, usize::try_from(len).unwrap_or(0))
}

/// Verifies via `getsockname()` and kernel `getsockopt` binding options that Unix socket
/// `sock` is bound strictly to `iface`.
#[cfg(unix)]
pub fn verify_socket_bound_to_interface<S: AsRawFd>(
    sock: &S,
    iface: &OsInterfaceInfo,
) -> io::Result<SocketAddr> {
    let fd = sock.as_raw_fd();
    let local = socket_local_addr_fd(fd)?;
    verify_local_addr_on_interface(local, iface)?;
    let family = match local {
        SocketAddr::V4(_) => SocketFamily::Ipv4,
        SocketAddr::V6(_) => SocketFamily::Ipv6,
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        platform::verify_fd_bound_to_interface(fd, iface, family)?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = family;
    }
    Ok(local)
}

#[cfg(unix)]
fn bind_fd_sockaddr(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
    match addr {
        SocketAddr::V4(v4) => {
            let mut sin: libc::sockaddr_in =
                // SAFETY: `sockaddr_in` is a C POD struct.
                unsafe { core::mem::zeroed() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            let len =
                libc::socklen_t::try_from(core::mem::size_of::<libc::sockaddr_in>()).unwrap_or(16);
            // SAFETY: `fd` is an open socket fd and `sin` is valid for `len` bytes.
            let rc = unsafe { libc::bind(fd, (&raw const sin).cast::<libc::sockaddr>(), len) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        SocketAddr::V6(v6) => {
            let mut sin6: libc::sockaddr_in6 =
                // SAFETY: `sockaddr_in6` is a C POD struct.
                unsafe { core::mem::zeroed() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sin6.sin6_scope_id = v6.scope_id();
            let len =
                libc::socklen_t::try_from(core::mem::size_of::<libc::sockaddr_in6>()).unwrap_or(28);
            // SAFETY: `fd` is an open socket fd and `sin6` is valid for `len` bytes.
            let rc = unsafe { libc::bind(fd, (&raw const sin6).cast::<libc::sockaddr>(), len) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }
}

#[cfg(unix)]
fn sockaddr_storage_to_addr(
    storage: &libc::sockaddr_storage,
    len: usize,
) -> io::Result<SocketAddr> {
    let family = i32::from(storage.ss_family);
    if family == libc::AF_INET {
        if len < core::mem::size_of::<libc::sockaddr_in>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated sockaddr_in",
            ));
        }
        // SAFETY: `ss_family == AF_INET` and `len >= size_of::<sockaddr_in>()` guarantees `storage`
        // holds an initialized `sockaddr_in`.
        let sin = unsafe {
            (&raw const *storage)
                .cast::<libc::sockaddr_in>()
                .read_unaligned()
        };
        let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
        let port = u16::from_be(sin.sin_port);
        Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    } else if family == libc::AF_INET6 {
        if len < core::mem::size_of::<libc::sockaddr_in6>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated sockaddr_in6",
            ));
        }
        // SAFETY: `ss_family == AF_INET6` and `len >= size_of::<sockaddr_in6>()` guarantees `storage`
        // holds an initialized `sockaddr_in6`.
        let sin6 = unsafe {
            (&raw const *storage)
                .cast::<libc::sockaddr_in6>()
                .read_unaligned()
        };
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Ok(SocketAddr::V6(SocketAddrV6::new(
            ip,
            port,
            sin6.sin6_flowinfo,
            sin6.sin6_scope_id,
        )))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported sockaddr family {family}"),
        ))
    }
}

/// Binds an unconnected raw Windows socket to `iface` via `IP_UNICAST_IF`/`IPV6_UNICAST_IF`.
#[cfg(windows)]
pub fn bind_raw_socket_to_interface(
    sock: RawSocket,
    iface: &OsInterfaceInfo,
    family: SocketFamily,
) -> io::Result<()> {
    validate_interface_info(iface)?;
    if !iface.is_up {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("interface '{}' is down; refusing socket bind", iface.name),
        ));
    }
    platform::bind_raw_socket_to_interface(sock, iface, family)
}

/// Binds an unconnected Windows socket implementing [`AsRawSocket`] to `iface`.
#[cfg(windows)]
pub fn bind_socket_to_interface<S: AsRawSocket>(
    sock: &S,
    iface: &OsInterfaceInfo,
    family: SocketFamily,
) -> io::Result<()> {
    bind_raw_socket_to_interface(sock.as_raw_socket(), iface, family)
}

/// Binds a Windows socket to `iface` (`IP_UNICAST_IF`/`IPV6_UNICAST_IF`) AND binds its
/// local endpoint to the adapter's unicast IP + `port` before `connect()`/`listen()`.
#[cfg(windows)]
pub fn bind_socket_to_interface_source<S: AsRawSocket>(
    sock: &S,
    iface: &OsInterfaceInfo,
    family: SocketFamily,
    port: u16,
) -> io::Result<SocketAddr> {
    let raw = sock.as_raw_socket();
    bind_raw_socket_to_interface(raw, iface, family)?;
    let src_ip = iface.first_addr_for(family).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("interface '{}' has no address for {:?}", iface.name, family),
        )
    })?;
    let local = SocketAddr::new(src_ip, port);
    platform::bind_raw_sockaddr(raw, local)?;
    socket_local_addr_raw(raw)
}

/// Reads the local bound [`SocketAddr`] of a Windows socket via `getsockname()`.
#[cfg(windows)]
pub fn socket_local_addr_raw(sock: RawSocket) -> io::Result<SocketAddr> {
    platform::socket_local_addr_raw(sock)
}

/// Verifies via `getsockname()` and kernel `getsockopt` (`IP_UNICAST_IF`/`IPV6_UNICAST_IF`
/// plus `IP_IFLIST`/`IP_GET_IFLIST` on UDP) that Windows socket `sock` is bound strictly to `iface`.
#[cfg(windows)]
pub fn verify_socket_bound_to_interface<S: AsRawSocket>(
    sock: &S,
    iface: &OsInterfaceInfo,
) -> io::Result<SocketAddr> {
    let raw = sock.as_raw_socket();
    let local = socket_local_addr_raw(raw)?;
    verify_local_addr_on_interface(local, iface)?;
    let family = match local {
        SocketAddr::V4(_) => SocketFamily::Ipv4,
        SocketAddr::V6(_) => SocketFamily::Ipv6,
    };
    platform::verify_raw_socket_bound_to_interface(raw, iface, family)?;
    Ok(local)
}

/// Zero-packet check proving a network namespace snapshot exposes only loopback
/// interfaces plus the single active target compartment interface `expected_if_name`.
pub fn verify_linux_netns_isolated(
    expected_if_name: &str,
    snapshot: &[OsInterfaceInfo],
) -> Result<(), String> {
    validate_interface_name(expected_if_name).map_err(|e| e.to_string())?;
    let mut found_expected = false;
    for iface in snapshot {
        if iface.name == expected_if_name {
            if !iface.is_up || iface.index.0 == 0 {
                return Err(format!(
                    "target compartment interface '{expected_if_name}' is not up"
                ));
            }
            if iface.ipv4_addrs.is_empty() && iface.ipv6_addrs.is_empty() {
                return Err(format!(
                    "target compartment interface '{expected_if_name}' has no assigned IP addresses"
                ));
            }
            found_expected = true;
            continue;
        }
        let is_loopback = iface.name == "lo"
            && (!iface.ipv4_addrs.is_empty() || !iface.ipv6_addrs.is_empty())
            && iface.ipv4_addrs.iter().all(Ipv4Addr::is_loopback)
            && iface.ipv6_addrs.iter().all(Ipv6Addr::is_loopback);
        if is_loopback {
            continue;
        }
        return Err(format!(
            "unexpected network interface '{}' present inside isolated namespace alongside '{}'",
            iface.name, expected_if_name
        ));
    }
    if !found_expected {
        return Err(format!(
            "expected compartment interface '{expected_if_name}' not found in namespace snapshot"
        ));
    }
    Ok(())
}

/// Computes normalized interface change events between two snapshots.
#[must_use]
pub fn diff_interface_snapshots(
    prev: &[OsInterfaceInfo],
    next: &[OsInterfaceInfo],
) -> Vec<(InterfaceEventKind, Option<String>, Option<InterfaceIndex>)> {
    let prev_map: BTreeMap<&str, &OsInterfaceInfo> =
        prev.iter().map(|i| (i.name.as_str(), i)).collect();
    let next_map: BTreeMap<&str, &OsInterfaceInfo> =
        next.iter().map(|i| (i.name.as_str(), i)).collect();

    let mut events = Vec::new();
    for (&name, &new_info) in &next_map {
        match prev_map.get(name) {
            None => events.push((
                InterfaceEventKind::Added,
                Some(name.to_owned()),
                Some(new_info.index),
            )),
            Some(&old_info) => {
                if old_info.index != new_info.index {
                    events.push((
                        InterfaceEventKind::Removed,
                        Some(name.to_owned()),
                        Some(old_info.index),
                    ));
                    events.push((
                        InterfaceEventKind::Added,
                        Some(name.to_owned()),
                        Some(new_info.index),
                    ));
                    continue;
                }
                if !old_info.is_up && new_info.is_up {
                    events.push((
                        InterfaceEventKind::Up,
                        Some(name.to_owned()),
                        Some(new_info.index),
                    ));
                } else if old_info.is_up && !new_info.is_up {
                    events.push((
                        InterfaceEventKind::Down,
                        Some(name.to_owned()),
                        Some(new_info.index),
                    ));
                }
                if old_info.ipv4_addrs != new_info.ipv4_addrs
                    || old_info.ipv6_addrs != new_info.ipv6_addrs
                {
                    events.push((
                        InterfaceEventKind::AddressChanged,
                        Some(name.to_owned()),
                        Some(new_info.index),
                    ));
                }
            }
        }
    }

    for (&name, &old_info) in &prev_map {
        if !next_map.contains_key(name) {
            events.push((
                InterfaceEventKind::Removed,
                Some(name.to_owned()),
                Some(old_info.index),
            ));
        }
    }

    events
}

/// Strips KAME embedded IPv6 scope ID from `fe80::/10` link-local bytes `[2..4]` on macOS/BSD.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[must_use]
pub(crate) fn strip_kame_ipv6_scope_id(mut octets: [u8; 16]) -> Ipv6Addr {
    if octets.first() == Some(&0xfe) && octets.get(1).is_some_and(|b| (b & 0xc0) == 0x80) {
        if let Some(b2) = octets.get_mut(2) {
            *b2 = 0;
        }
        if let Some(b3) = octets.get_mut(3) {
            *b3 = 0;
        }
    }
    Ipv6Addr::from(octets)
}

/// Parses `DNS=` entries from `/run/systemd/resolve/netif/<index>` content.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[must_use]
pub(crate) fn parse_systemd_netif_dns(contents: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("DNS=") else {
            continue;
        };
        for token in rest.split_whitespace() {
            let addr_part = token.split('%').next().unwrap_or(token);
            if let Ok(ip) = addr_part.parse::<IpAddr>()
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out
}

/// Parses `nameserver` entries from `/etc/resolv.conf` (ignoring loopback stubs like `127.0.0.53`).
/// If an entry carries a `%zone` suffix, it is included only when `zone == iface_name` or `zone == index`.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
#[must_use]
pub(crate) fn parse_resolv_conf_dns(
    contents: &str,
    iface_name: &str,
    if_index: u32,
) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let idx_str = if_index.to_string();
    for line in contents.lines() {
        let no_comment = line.split(['#', ';']).next().unwrap_or("").trim();
        let Some(rest) = no_comment.strip_prefix("nameserver") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };
        let (addr_part, zone_opt) = match token.split_once('%') {
            Some((a, z)) => (a, Some(z)),
            None => (token, None),
        };
        if let Some(zone) = zone_opt
            && zone != iface_name
            && zone != idx_str
        {
            continue;
        }
        if let Ok(ip) = addr_part.parse::<IpAddr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_interface_snapshot_diff_and_local_addr_verification() {
        let lo = OsInterfaceInfo {
            index: InterfaceIndex(1),
            name: "lo".to_owned(),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::LOCALHOST],
            ipv6_addrs: vec![Ipv6Addr::LOCALHOST],
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: None,
        };
        let tun_up = OsInterfaceInfo {
            index: InterfaceIndex(5),
            name: "wg-vpn0".to_owned(),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::new(10, 8, 0, 2)],
            ipv6_addrs: Vec::new(),
            dns_servers: Vec::new(),
            os_luid: Some(0xDEAD_BEEF),
            os_guid: Some("{1234}".to_owned()),
        };
        let tun_down = OsInterfaceInfo {
            is_up: false,
            ipv4_addrs: Vec::new(),
            ..tun_up.clone()
        };

        assert!(
            verify_local_addr_on_interface(
                "10.8.0.2:51413"
                    .parse()
                    .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0))),
                &tun_up
            )
            .is_ok()
        );
        assert!(
            verify_local_addr_on_interface(
                "0.0.0.0:51413"
                    .parse()
                    .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0))),
                &tun_up
            )
            .is_err()
        );
        assert!(
            verify_local_addr_on_interface(
                "192.168.1.2:51413"
                    .parse()
                    .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0))),
                &tun_up
            )
            .is_err()
        );

        let events = diff_interface_snapshots(&[lo.clone(), tun_up], &[lo, tun_down]);
        assert_eq!(
            events,
            vec![
                (
                    InterfaceEventKind::Down,
                    Some("wg-vpn0".to_owned()),
                    Some(InterfaceIndex(5))
                ),
                (
                    InterfaceEventKind::AddressChanged,
                    Some("wg-vpn0".to_owned()),
                    Some(InterfaceIndex(5))
                ),
            ]
        );
    }

    #[test]
    fn miri_validate_interface_inputs_rejects_zero_index_and_bad_names() {
        assert!(validate_interface_name("").is_err());
        assert!(validate_interface_name("   \t").is_err());
        assert!(validate_interface_name("eth0\0").is_err());
        assert_eq!(
            validate_interface_name("").err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        assert!(validate_interface_name("wg0").is_ok());

        let zero_idx = OsInterfaceInfo {
            index: InterfaceIndex(0),
            name: "wg0".to_owned(),
            is_up: true,
            ipv4_addrs: Vec::new(),
            ipv6_addrs: Vec::new(),
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: None,
        };
        assert_eq!(
            validate_interface_info(&zero_idx).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );

        let blank_name = OsInterfaceInfo {
            index: InterfaceIndex(3),
            name: "  ".to_owned(),
            ..zero_idx.clone()
        };
        assert_eq!(
            validate_interface_info(&blank_name).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );

        let nul_name = OsInterfaceInfo {
            index: InterfaceIndex(3),
            name: "tun0\0".to_owned(),
            ..zero_idx
        };
        assert_eq!(
            validate_interface_info(&nul_name).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }

    #[test]
    fn miri_diff_detects_interface_index_recreation_and_kame_scope_strip() {
        let old = OsInterfaceInfo {
            index: InterfaceIndex(5),
            name: "wg0".to_owned(),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::new(10, 8, 0, 2)],
            ipv6_addrs: Vec::new(),
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: None,
        };
        let recreated = OsInterfaceInfo {
            index: InterfaceIndex(9),
            ..old.clone()
        };
        let events = diff_interface_snapshots(&[old], &[recreated]);
        assert_eq!(
            events,
            vec![
                (
                    InterfaceEventKind::Removed,
                    Some("wg0".to_owned()),
                    Some(InterfaceIndex(5)),
                ),
                (
                    InterfaceEventKind::Added,
                    Some("wg0".to_owned()),
                    Some(InterfaceIndex(9)),
                ),
            ]
        );

        let link_local_kame = [0xfe, 0x80, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            strip_kame_ipv6_scope_id(link_local_kame),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)
        );
        let global_v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            strip_kame_ipv6_scope_id(global_v6),
            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)
        );
    }

    #[test]
    fn miri_dns_file_parsers_extract_non_loopback_servers() {
        let netif = "# systemd-resolved\nDNS=10.64.0.1 127.0.0.53 fd00::1%wg0\nLLMNR=no\n";
        assert_eq!(
            parse_systemd_netif_dns(netif),
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1)),
                "fd00::1"
                    .parse::<IpAddr>()
                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ]
        );

        let resolv = "nameserver 127.0.0.53\nnameserver 1.1.1.1 # cf\nnameserver fe80::1%utun3\nnameserver fe80::2%en0\n";
        assert_eq!(
            parse_resolv_conf_dns(resolv, "utun3", 12),
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                "fe80::1"
                    .parse::<IpAddr>()
                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ]
        );
    }

    #[test]
    fn miri_verify_linux_netns_isolated_accepts_only_lo_and_target_iface() {
        let lo = OsInterfaceInfo {
            index: InterfaceIndex(1),
            name: "lo".to_owned(),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::LOCALHOST],
            ipv6_addrs: vec![Ipv6Addr::LOCALHOST],
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: None,
        };
        let wg0 = OsInterfaceInfo {
            index: InterfaceIndex(5),
            name: "wg-vpn0".to_owned(),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::new(10, 200, 2, 2)],
            ipv6_addrs: Vec::new(),
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: None,
        };
        let eth0 = OsInterfaceInfo {
            index: InterfaceIndex(2),
            name: "eth0".to_owned(),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 50)],
            ipv6_addrs: Vec::new(),
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: None,
        };

        assert!(verify_linux_netns_isolated("wg-vpn0", &[lo.clone(), wg0.clone()]).is_ok());
        assert!(verify_linux_netns_isolated("wg-vpn0", core::slice::from_ref(&lo)).is_err());
        let unaddressed_lo_prefixed = OsInterfaceInfo {
            index: InterfaceIndex(6),
            name: "local0".to_owned(),
            is_up: false,
            ipv4_addrs: Vec::new(),
            ipv6_addrs: Vec::new(),
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: None,
        };
        assert!(
            verify_linux_netns_isolated(
                "wg-vpn0",
                &[lo.clone(), wg0.clone(), unaddressed_lo_prefixed]
            )
            .is_err()
        );
        let empty_lo = OsInterfaceInfo {
            ipv4_addrs: Vec::new(),
            ipv6_addrs: Vec::new(),
            ..lo.clone()
        };
        assert!(verify_linux_netns_isolated("wg-vpn0", &[empty_lo, wg0.clone()]).is_err());
        let Err(leak_err) = verify_linux_netns_isolated("wg-vpn0", &[lo, wg0, eth0]) else {
            panic!("eth0 alongside wg-vpn0 must fail netns isolation check");
        };
        assert!(leak_err.contains("eth0"));
    }

    #[cfg(all(not(miri), any(windows, target_os = "linux", target_os = "macos")))]
    #[test]
    fn verify_socket_bound_to_interface_enforces_kernel_getsockopt_and_rejects_ip_only() {
        let ifaces = list_network_interfaces()
            .unwrap_or_else(|e| panic!("list_network_interfaces failed: {e}"));
        let lo_iface = ifaces
            .iter()
            .find(|i| i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
            .cloned()
            .unwrap_or_else(|| panic!("active IPv4 loopback interface missing"));

        #[cfg(windows)]
        {
            use windows_sys::Win32::Networking::WinSock::{
                AF_INET, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_TCP, IPPROTO_UDP, SOCK_DGRAM,
                SOCK_STREAM, SOCKET_ERROR, WSADATA, WSAStartup, closesocket, setsockopt,
                socket as wsa_socket,
            };

            let mut wsa = WSADATA::default();
            // SAFETY: `wsa` is live stack storage initialized by Winsock `WSAStartup`.
            let wsa_rc = unsafe { WSAStartup(0x0202, &raw mut wsa) };
            assert_eq!(wsa_rc, 0, "WSAStartup failed: {wsa_rc}");

            struct OwnedWsa(usize);
            impl Drop for OwnedWsa {
                fn drop(&mut self) {
                    if self.0 != usize::MAX {
                        // SAFETY: `self.0` is an exclusively owned Winsock handle.
                        unsafe {
                            let _ = closesocket(self.0);
                        }
                    }
                }
            }
            impl AsRawSocket for OwnedWsa {
                fn as_raw_socket(&self) -> RawSocket {
                    self.0 as RawSocket
                }
            }

            // Negative control: bind(127.0.0.1:0) without interface sockopt MUST FAIL PermissionDenied.
            // SAFETY: Allocates an IPv4 UDP socket closed deterministically on drop.
            let ip_only_udp =
                OwnedWsa(unsafe { wsa_socket(i32::from(AF_INET), SOCK_DGRAM, IPPROTO_UDP) });
            assert_ne!(ip_only_udp.0, usize::MAX);
            platform::bind_raw_sockaddr(
                ip_only_udp.as_raw_socket(),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            )
            .unwrap_or_else(|e| panic!("bind ip_only_udp: {e}"));
            let Err(udp_err) = verify_socket_bound_to_interface(&ip_only_udp, &lo_iface) else {
                panic!("IP-only UDP socket must fail kernel getsockopt binding verification");
            };
            assert_eq!(udp_err.kind(), io::ErrorKind::PermissionDenied);

            // SAFETY: Allocates an IPv4 TCP socket closed deterministically on drop.
            let ip_only_tcp =
                OwnedWsa(unsafe { wsa_socket(i32::from(AF_INET), SOCK_STREAM, IPPROTO_TCP) });
            assert_ne!(ip_only_tcp.0, usize::MAX);
            platform::bind_raw_sockaddr(
                ip_only_tcp.as_raw_socket(),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            )
            .unwrap_or_else(|e| panic!("bind ip_only_tcp: {e}"));
            let Err(tcp_err) = verify_socket_bound_to_interface(&ip_only_tcp, &lo_iface) else {
                panic!("IP-only TCP socket must fail kernel getsockopt binding verification");
            };
            assert_eq!(tcp_err.kind(), io::ErrorKind::PermissionDenied);

            // Positive control (UDP + IP_UNICAST_IF + IP_IFLIST + IP_ADD_IFLIST).
            // SAFETY: Allocates an IPv4 UDP socket closed deterministically on drop.
            let bound_udp =
                OwnedWsa(unsafe { wsa_socket(i32::from(AF_INET), SOCK_DGRAM, IPPROTO_UDP) });
            assert_ne!(bound_udp.0, usize::MAX);
            bind_socket_to_interface_source(&bound_udp, &lo_iface, SocketFamily::Ipv4, 0)
                .unwrap_or_else(|e| panic!("bind_socket_to_interface_source udp: {e}"));
            let verified_udp = verify_socket_bound_to_interface(&bound_udp, &lo_iface)
                .unwrap_or_else(|e| panic!("bound UDP must pass verification: {e}"));
            assert_eq!(verified_udp.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

            // Negative control (Windows UDP): IP_UNICAST_IF without IP_IFLIST/IP_ADD_IFLIST MUST FAIL PermissionDenied.
            // SAFETY: Allocates an IPv4 UDP socket closed deterministically on drop.
            let no_iflist_udp =
                OwnedWsa(unsafe { wsa_socket(i32::from(AF_INET), SOCK_DGRAM, IPPROTO_UDP) });
            assert_ne!(no_iflist_udp.0, usize::MAX);
            let net_idx = lo_iface.index.0.to_be();
            // SAFETY: `no_iflist_udp.0` is a live UDP socket and `net_idx` is 4-byte stack storage.
            let rc_uif = unsafe {
                setsockopt(
                    no_iflist_udp.0,
                    IPPROTO_IP,
                    IP_UNICAST_IF,
                    (&raw const net_idx).cast::<u8>(),
                    4,
                )
            };
            assert_ne!(rc_uif, SOCKET_ERROR);
            platform::bind_raw_sockaddr(
                no_iflist_udp.as_raw_socket(),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            )
            .unwrap_or_else(|e| panic!("bind_raw_sockaddr: {e}"));
            let Err(no_iflist_err) = verify_socket_bound_to_interface(&no_iflist_udp, &lo_iface)
            else {
                panic!("UDP without IP_IFLIST must fail PermissionDenied");
            };
            assert_eq!(no_iflist_err.kind(), io::ErrorKind::PermissionDenied);

            // Positive control (Windows TCP).
            // SAFETY: Allocates an IPv4 TCP socket closed deterministically on drop.
            let bound_tcp =
                OwnedWsa(unsafe { wsa_socket(i32::from(AF_INET), SOCK_STREAM, IPPROTO_TCP) });
            assert_ne!(bound_tcp.0, usize::MAX);
            bind_socket_to_interface_source(&bound_tcp, &lo_iface, SocketFamily::Ipv4, 0)
                .unwrap_or_else(|e| panic!("bind_socket_to_interface_source tcp: {e}"));
            let verified_tcp = verify_socket_bound_to_interface(&bound_tcp, &lo_iface)
                .unwrap_or_else(|e| panic!("bound TCP must pass verification: {e}"));
            assert_eq!(verified_tcp.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            struct OwnedFd(RawFd);
            impl Drop for OwnedFd {
                fn drop(&mut self) {
                    if self.0 >= 0 {
                        // SAFETY: `self.0` is an exclusively owned valid file descriptor.
                        unsafe {
                            let _ = libc::close(self.0);
                        }
                    }
                }
            }
            impl AsRawFd for OwnedFd {
                fn as_raw_fd(&self) -> RawFd {
                    self.0
                }
            }

            // Negative control: IP-only bind(127.0.0.1:0) without SO_BINDTODEVICE MUST FAIL PermissionDenied.
            // SAFETY: Allocates an AF_INET UDP socket closed deterministically on drop.
            let ip_only_udp = OwnedFd(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) });
            assert!(ip_only_udp.0 >= 0);
            bind_fd_sockaddr(
                ip_only_udp.as_raw_fd(),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            )
            .unwrap_or_else(|e| panic!("linux ip-only udp bind: {e}"));
            let Err(udp_err) = verify_socket_bound_to_interface(&ip_only_udp, &lo_iface) else {
                panic!("IP-only Linux UDP socket must fail kernel getsockopt verification");
            };
            assert_eq!(udp_err.kind(), io::ErrorKind::PermissionDenied);

            // Positive control (Linux UDP + TCP).
            // SAFETY: Allocates an AF_INET UDP socket closed deterministically on drop.
            let bound_udp = OwnedFd(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) });
            assert!(bound_udp.0 >= 0);
            bind_socket_to_interface_source(&bound_udp, &lo_iface, SocketFamily::Ipv4, 0)
                .unwrap_or_else(|e| panic!("linux bind udp: {e}"));
            verify_socket_bound_to_interface(&bound_udp, &lo_iface)
                .unwrap_or_else(|e| panic!("linux bound udp verify: {e}"));

            // SAFETY: Allocates an AF_INET TCP socket closed deterministically on drop.
            let bound_tcp = OwnedFd(unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) });
            assert!(bound_tcp.0 >= 0);
            bind_socket_to_interface_source(&bound_tcp, &lo_iface, SocketFamily::Ipv4, 0)
                .unwrap_or_else(|e| panic!("linux bind tcp: {e}"));
            verify_socket_bound_to_interface(&bound_tcp, &lo_iface)
                .unwrap_or_else(|e| panic!("linux bound tcp verify: {e}"));
        }
    }

    #[cfg(all(not(miri), target_os = "macos"))]
    #[test]
    fn macos_interface_lookup_ipv6_bound_if_and_watcher_lifecycle() {
        struct OwnedFd(RawFd);
        impl Drop for OwnedFd {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    // SAFETY: `self.0` is an exclusively owned valid file descriptor.
                    unsafe {
                        let _ = libc::close(self.0);
                    }
                }
            }
        }
        impl AsRawFd for OwnedFd {
            fn as_raw_fd(&self) -> RawFd {
                self.0
            }
        }

        let ifaces = list_network_interfaces()
            .unwrap_or_else(|e| panic!("list_network_interfaces failed: {e}"));
        let lo_iface = ifaces
            .iter()
            .find(|i| i.name == "lo0" && i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
            .cloned()
            .unwrap_or_else(|| panic!("active macOS lo0 interface with 127.0.0.1 missing"));

        let lo_idx = platform::if_nametoindex("lo0")
            .unwrap_or_else(|e| panic!("if_nametoindex(\"lo0\") failed: {e}"));
        assert_eq!(lo_idx, lo_iface.index);

        let missing_err = platform::if_nametoindex("diskrete_nonexistent_if99")
            .err()
            .unwrap_or_else(|| panic!("missing interface must fail"));
        assert_eq!(missing_err.kind(), io::ErrorKind::NotFound);

        let invalid_err = platform::if_nametoindex("bad name!")
            .err()
            .unwrap_or_else(|| panic!("invalid interface name must fail"));
        assert_eq!(invalid_err.kind(), io::ErrorKind::InvalidInput);

        if lo_iface.ipv6_addrs.contains(&Ipv6Addr::LOCALHOST) {
            // Negative control: IPv6 loopback bind without `IPV6_BOUND_IF` must fail verification.
            // SAFETY: Allocates an AF_INET6 UDP socket closed deterministically on drop.
            let ip_only_v6 = OwnedFd(unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) });
            assert!(ip_only_v6.0 >= 0);
            bind_fd_sockaddr(
                ip_only_v6.as_raw_fd(),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
            )
            .unwrap_or_else(|e| panic!("macOS ip-only ipv6 udp bind: {e}"));
            let Err(v6_err) = verify_socket_bound_to_interface(&ip_only_v6, &lo_iface) else {
                panic!("IP-only macOS IPv6 UDP socket must fail IPV6_BOUND_IF verification");
            };
            assert_eq!(v6_err.kind(), io::ErrorKind::PermissionDenied);

            // Positive control (IPv6 UDP + TCP bound via `IPV6_BOUND_IF`).
            // SAFETY: Allocates an AF_INET6 UDP socket closed deterministically on drop.
            let bound_v6_udp =
                OwnedFd(unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) });
            assert!(bound_v6_udp.0 >= 0);
            bind_socket_to_interface_source(&bound_v6_udp, &lo_iface, SocketFamily::Ipv6, 0)
                .unwrap_or_else(|e| panic!("macOS bind ipv6 udp: {e}"));
            verify_socket_bound_to_interface(&bound_v6_udp, &lo_iface)
                .unwrap_or_else(|e| panic!("macOS bound ipv6 udp verify: {e}"));

            // SAFETY: Allocates an AF_INET6 TCP socket closed deterministically on drop.
            let bound_v6_tcp =
                OwnedFd(unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0) });
            assert!(bound_v6_tcp.0 >= 0);
            bind_socket_to_interface_source(&bound_v6_tcp, &lo_iface, SocketFamily::Ipv6, 0)
                .unwrap_or_else(|e| panic!("macOS bind ipv6 tcp: {e}"));
            verify_socket_bound_to_interface(&bound_v6_tcp, &lo_iface)
                .unwrap_or_else(|e| panic!("macOS bound ipv6 tcp verify: {e}"));
        }

        let watcher = InterfaceWatcher::spawn()
            .unwrap_or_else(|e| panic!("macOS InterfaceWatcher::spawn failed: {e}"));
        let snap = watcher
            .snapshot()
            .unwrap_or_else(|e| panic!("macOS InterfaceWatcher::snapshot failed: {e}"));
        assert!(snap.iter().any(|i| i.name == "lo0"));
        drop(watcher);
    }
}
