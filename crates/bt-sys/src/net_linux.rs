//! Linux `NETLINK_ROUTE` enumeration, live route/address watcher, and
//! `SO_BINDTODEVICE` socket binding.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::net::IpAddr;
use std::os::unix::io::RawFd;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use crate::InterfaceIndex;
use crate::net::{
    InterfaceEventKind, OsInterfaceEvent, OsInterfaceInfo, SocketFamily, diff_interface_snapshots,
    parse_resolv_conf_dns, parse_systemd_netif_dns, validate_interface_info,
    validate_interface_name,
};
use crate::netlink::{
    ParsedNetlinkMsg, RTM_GETADDR, RTM_GETLINK, encode_route_dump_request, parse_netlink_messages,
};

struct OwnedFd(RawFd);

impl OwnedFd {
    fn as_raw(&self) -> RawFd {
        self.0
    }
}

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

pub fn if_nametoindex(name: &str) -> io::Result<InterfaceIndex> {
    validate_interface_name(name)?;
    let c_name = CString::new(name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name contains interior NUL byte",
        )
    })?;
    // SAFETY: `c_name` is a valid NUL-terminated C string for the duration of the call.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENXIO) || err.raw_os_error() == Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("network interface '{name}' not found"),
            ));
        }
        return Err(err);
    }
    Ok(InterfaceIndex(idx))
}

pub fn bind_fd_to_interface(
    fd: RawFd,
    iface: &OsInterfaceInfo,
    _family: SocketFamily,
) -> io::Result<()> {
    validate_interface_info(iface)?;
    let c_name = CString::new(iface.name.as_str()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name contains interior NUL byte",
        )
    })?;
    let bytes = c_name.as_bytes_with_nul();
    if bytes.len() > libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "interface name '{}' exceeds Linux IFNAMSIZ ({})",
                iface.name,
                libc::IFNAMSIZ
            ),
        ));
    }
    let optlen = libc::socklen_t::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "optlen overflow"))?;
    // SAFETY: `fd` is an open socket descriptor and `bytes` is valid NUL-terminated memory of length `optlen`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr().cast::<libc::c_void>(),
            optlen,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(
    target_arch = "sparc",
    target_arch = "sparc64",
    target_arch = "mips",
    target_arch = "mips64"
))]
const LINUX_SO_BINDTOIFINDEX: libc::c_int = 0x0041;
#[cfg(not(any(
    target_arch = "sparc",
    target_arch = "sparc64",
    target_arch = "mips",
    target_arch = "mips64"
)))]
const LINUX_SO_BINDTOIFINDEX: libc::c_int = 62;

pub(crate) fn parse_bindtodevice_opt(buf: &[u8]) -> Option<&str> {
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    if nul_pos == 0 {
        return None;
    }
    let raw = buf.get(..nul_pos)?;
    core::str::from_utf8(raw).ok()
}

pub fn verify_fd_bound_to_interface(
    fd: RawFd,
    iface: &OsInterfaceInfo,
    _family: SocketFamily,
) -> io::Result<()> {
    validate_interface_info(iface)?;
    let mut bound_idx: u32 = 0;
    let mut idx_len = libc::socklen_t::try_from(core::mem::size_of::<u32>()).unwrap_or(4);
    // SAFETY: `fd` is an open socket descriptor and `bound_idx` is 4-byte stack storage.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            LINUX_SO_BINDTOIFINDEX,
            (&raw mut bound_idx).cast::<libc::c_void>(),
            &raw mut idx_len,
        )
    };
    if rc == 0 && usize::try_from(idx_len).unwrap_or(0) >= core::mem::size_of::<u32>() {
        if bound_idx != iface.index.0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "socket SO_BINDTOIFINDEX mismatch: bound to {bound_idx}, expected {} ('{}')",
                    iface.index.0, iface.name
                ),
            ));
        }
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if rc == 0 || err.raw_os_error() == Some(libc::ENOPROTOOPT) {
        let mut dev_buf = [0_u8; libc::IFNAMSIZ];
        let mut dev_len = libc::socklen_t::try_from(dev_buf.len()).unwrap_or(16);
        // SAFETY: `fd` is an open socket descriptor and `dev_buf` has `dev_len` writable bytes.
        let rc_dev = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                dev_buf.as_mut_ptr().cast::<libc::c_void>(),
                &raw mut dev_len,
            )
        };
        if rc_dev != 0 {
            return Err(io::Error::last_os_error());
        }
        let actual_len = usize::try_from(dev_len).unwrap_or(0).min(dev_buf.len());
        let slice = dev_buf.get(..actual_len).unwrap_or(&[]);
        if parse_bindtodevice_opt(slice) != Some(iface.name.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("socket SO_BINDTODEVICE mismatch: expected '{}'", iface.name),
            ));
        }
        return Ok(());
    }
    Err(err)
}

pub fn list_network_interfaces() -> io::Result<Vec<OsInterfaceInfo>> {
    let sock = open_netlink_socket(0)?;
    let mut by_index: BTreeMap<u32, OsInterfaceInfo> = BTreeMap::new();

    let link_msgs = netlink_dump(sock.as_raw(), RTM_GETLINK, 1)?;
    for msg in link_msgs {
        if let ParsedNetlinkMsg::Link {
            is_del: false,
            index,
            flags,
            name: Some(name),
        } = msg
        {
            let up_mask = u32::try_from(libc::IFF_UP | libc::IFF_RUNNING).unwrap_or(0x41);
            let is_up = (flags & up_mask) == up_mask;
            by_index.insert(
                index,
                OsInterfaceInfo {
                    index: InterfaceIndex(index),
                    name,
                    is_up,
                    ipv4_addrs: Vec::new(),
                    ipv6_addrs: Vec::new(),
                    dns_servers: Vec::new(),
                    os_luid: None,
                    os_guid: None,
                },
            );
        }
    }

    let addr_msgs = netlink_dump(sock.as_raw(), RTM_GETADDR, 2)?;
    for msg in addr_msgs {
        if let ParsedNetlinkMsg::Addr {
            is_del: false,
            index,
            addr: Some(ip),
            ..
        } = msg
            && let Some(entry) = by_index.get_mut(&index)
        {
            match ip {
                IpAddr::V4(v4) => {
                    if !entry.ipv4_addrs.contains(&v4) {
                        entry.ipv4_addrs.push(v4);
                    }
                }
                IpAddr::V6(v6) => {
                    if !entry.ipv6_addrs.contains(&v6) {
                        entry.ipv6_addrs.push(v6);
                    }
                }
            }
        }
    }

    let resolv_conf = std::fs::read_to_string("/run/systemd/resolve/resolv.conf")
        .or_else(|_| std::fs::read_to_string("/etc/resolv.conf"))
        .ok();
    for entry in by_index.values_mut() {
        let netif_path = format!("/run/systemd/resolve/netif/{}", entry.index.0);
        if let Ok(netif_contents) = std::fs::read_to_string(netif_path) {
            entry.dns_servers = parse_systemd_netif_dns(&netif_contents);
        }
        if entry.dns_servers.is_empty()
            && entry.is_up
            && entry.name != "lo"
            && (!entry.ipv4_addrs.is_empty() || !entry.ipv6_addrs.is_empty())
            && let Some(ref rc) = resolv_conf
        {
            entry.dns_servers = parse_resolv_conf_dns(rc, &entry.name, entry.index.0);
        }
    }

    Ok(by_index.into_values().collect())
}

fn open_netlink_socket(groups: u32) -> io::Result<OwnedFd> {
    // SAFETY: Creates a new Netlink route socket with close-on-exec flag.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = OwnedFd(raw);
    // SAFETY: `sockaddr_nl` is a C POD struct where all-zeroes is valid prior to populating fields.
    let mut sa: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    sa.nl_pid = 0;
    sa.nl_groups = groups;
    let sa_len = libc::socklen_t::try_from(size_of::<libc::sockaddr_nl>()).unwrap_or(12);
    // SAFETY: `fd` is a valid Netlink socket and `sa` points to `sa_len` initialized bytes.
    let rc = unsafe {
        libc::bind(
            fd.as_raw(),
            (&raw const sa).cast::<libc::sockaddr>(),
            sa_len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn netlink_dump(fd: RawFd, nlmsg_type: u16, seq: u32) -> io::Result<Vec<ParsedNetlinkMsg>> {
    let req = encode_route_dump_request(nlmsg_type, seq, libc::AF_UNSPEC as u8);
    loop {
        // SAFETY: `fd` is a valid Netlink socket and `req` is a 20-byte initialized stack buffer.
        let sent = unsafe { libc::send(fd, req.as_ptr().cast::<libc::c_void>(), req.len(), 0) };
        if sent >= 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }

    let mut all = Vec::new();
    let mut buf = vec![0_u8; 32 * 1024];
    loop {
        // SAFETY: `fd` is a valid Netlink socket and `buf` is valid writable storage of `buf.len()` bytes.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            break;
        }
        let len = usize::try_from(n).unwrap_or(0);
        let Some(slice) = buf.get(..len) else {
            break;
        };
        let msgs = parse_netlink_messages(slice).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("netlink parse: {e:?}"))
        })?;
        let mut done = false;
        for msg in msgs {
            match msg {
                ParsedNetlinkMsg::Done => {
                    done = true;
                }
                ParsedNetlinkMsg::Error(code) if code != 0 => {
                    return Err(io::Error::from_raw_os_error(code.saturating_neg()));
                }
                other => all.push(other),
            }
        }
        if done {
            break;
        }
    }
    Ok(all)
}

pub struct PlatformWatcher {
    stop_pipe_wr: OwnedFd,
    thread: Option<JoinHandle<()>>,
}

impl PlatformWatcher {
    pub fn spawn(tx: mpsc::Sender<OsInterfaceEvent>) -> io::Result<Self> {
        let groups = u32::try_from(
            libc::RTMGRP_LINK
                | libc::RTMGRP_IPV4_IFADDR
                | libc::RTMGRP_IPV6_IFADDR
                | libc::RTMGRP_IPV4_ROUTE
                | libc::RTMGRP_IPV6_ROUTE,
        )
        .unwrap_or(0x551);
        let nl_fd = open_netlink_socket(groups)?;
        set_nonblocking(nl_fd.as_raw())?;

        let mut pipe_fds = [-1_i32; 2];
        // SAFETY: `pipe_fds` points to 2 writable `c_int` slots.
        let rc = unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let [raw_rd, raw_wr] = pipe_fds;
        let pipe_rd = OwnedFd(raw_rd);
        let pipe_wr = OwnedFd(raw_wr);

        let initial = list_network_interfaces()?;
        let handle = thread::Builder::new()
            .name("bt-sys-netlink-watch".to_owned())
            .spawn(move || {
                watch_loop(nl_fd, pipe_rd, tx, initial);
            })?;

        Ok(Self {
            stop_pipe_wr: pipe_wr,
            thread: Some(handle),
        })
    }
}

impl Drop for PlatformWatcher {
    fn drop(&mut self) {
        let byte = [1_u8; 1];
        // SAFETY: `stop_pipe_wr` is a valid non-blocking pipe write fd; writing 1 byte wakes `poll`.
        unsafe {
            let _ = libc::write(
                self.stop_pipe_wr.as_raw(),
                byte.as_ptr().cast::<libc::c_void>(),
                1,
            );
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is a valid open file descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is valid and `flags | O_NONBLOCK` is a valid status flag mask.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetlinkRecvAction {
    DrainDone,
    BufferOverflowResync,
    Fatal,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn classify_netlink_recv_error(
    raw_os_error: Option<i32>,
    kind: io::ErrorKind,
) -> NetlinkRecvAction {
    if kind == io::ErrorKind::WouldBlock || kind == io::ErrorKind::Interrupted {
        return NetlinkRecvAction::DrainDone;
    }
    if raw_os_error == Some(libc::ENOBUFS) {
        return NetlinkRecvAction::BufferOverflowResync;
    }
    NetlinkRecvAction::Fatal
}

fn emit_watcher_error(tx: &mpsc::Sender<OsInterfaceEvent>) {
    let _ = tx.send(OsInterfaceEvent {
        kind: InterfaceEventKind::WatcherError,
        interface_name: None,
        index: None,
        snapshot: Vec::new(),
    });
}

fn watch_loop(
    nl_fd: OwnedFd,
    pipe_rd: OwnedFd,
    tx: mpsc::Sender<OsInterfaceEvent>,
    mut prev_snapshot: Vec<OsInterfaceInfo>,
) {
    let mut recv_buf = vec![0_u8; 16 * 1024];
    loop {
        let mut fds = [
            libc::pollfd {
                fd: nl_fd.as_raw(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: pipe_rd.as_raw(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        // SAFETY: `fds` points to 2 valid `pollfd` structs for the synchronous `poll` call.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            emit_watcher_error(&tx);
            break;
        }

        let [nl_pfd, pipe_pfd] = fds;
        if (pipe_pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            break;
        }
        if (nl_pfd.revents & libc::POLLNVAL) != 0 {
            emit_watcher_error(&tx);
            break;
        }

        if (nl_pfd.revents & (libc::POLLIN | libc::POLLERR)) != 0 {
            let mut saw_change = false;
            let mut force_resync = (nl_pfd.revents & libc::POLLERR) != 0;
            let mut route_events: BTreeSet<(Option<InterfaceIndex>, bool)> = BTreeSet::new();
            loop {
                // SAFETY: `nl_fd` is valid and `recv_buf` is valid writable storage.
                let n = unsafe {
                    libc::recv(
                        nl_fd.as_raw(),
                        recv_buf.as_mut_ptr().cast::<libc::c_void>(),
                        recv_buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    match classify_netlink_recv_error(err.raw_os_error(), err.kind()) {
                        NetlinkRecvAction::DrainDone => break,
                        NetlinkRecvAction::BufferOverflowResync => {
                            saw_change = true;
                            force_resync = true;
                            break;
                        }
                        NetlinkRecvAction::Fatal => {
                            emit_watcher_error(&tx);
                            return;
                        }
                    }
                }
                if n == 0 {
                    break;
                }
                saw_change = true;
                if let Ok(len) = usize::try_from(n)
                    && let Some(packet) = recv_buf.get(..len)
                {
                    match parse_netlink_messages(packet) {
                        Ok(msgs) => {
                            for msg in msgs {
                                if let ParsedNetlinkMsg::Route { dst_len, oif, .. } = msg {
                                    let index = oif.and_then(InterfaceIndex::new);
                                    let _ = route_events.insert((index, dst_len <= 1));
                                }
                            }
                        }
                        Err(_) => {
                            force_resync = true;
                        }
                    }
                } else {
                    force_resync = true;
                }
            }

            if saw_change {
                match list_network_interfaces() {
                    Ok(next_snapshot) => {
                        let diffs = diff_interface_snapshots(&prev_snapshot, &next_snapshot);
                        if force_resync {
                            let _ = tx.send(OsInterfaceEvent {
                                kind: InterfaceEventKind::SnapshotRefresh,
                                interface_name: None,
                                index: None,
                                snapshot: next_snapshot.clone(),
                            });
                        } else {
                            for (kind, interface_name, index) in diffs {
                                let _ = tx.send(OsInterfaceEvent {
                                    kind,
                                    interface_name,
                                    index,
                                    snapshot: next_snapshot.clone(),
                                });
                            }
                            for (index, is_default_route) in route_events {
                                let _ = tx.send(OsInterfaceEvent {
                                    kind: InterfaceEventKind::RouteChanged {
                                        index,
                                        is_default_route,
                                    },
                                    interface_name: None,
                                    index,
                                    snapshot: next_snapshot.clone(),
                                });
                            }
                        }
                        prev_snapshot = next_snapshot;
                    }
                    Err(_) => {
                        emit_watcher_error(&tx);
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_classify_netlink_recv_errors_resyncs_enobufs_and_fails_fatal() {
        assert_eq!(
            classify_netlink_recv_error(Some(libc::EAGAIN), io::ErrorKind::WouldBlock),
            NetlinkRecvAction::DrainDone
        );
        assert_eq!(
            classify_netlink_recv_error(Some(libc::EINTR), io::ErrorKind::Interrupted),
            NetlinkRecvAction::DrainDone
        );
        assert_eq!(
            classify_netlink_recv_error(Some(libc::ENOBUFS), io::ErrorKind::Other),
            NetlinkRecvAction::BufferOverflowResync
        );
        assert_eq!(
            classify_netlink_recv_error(Some(libc::EBADF), io::ErrorKind::Other),
            NetlinkRecvAction::Fatal
        );
    }

    #[test]
    fn miri_parse_bindtodevice_opt_handles_nul_and_empty() {
        assert_eq!(parse_bindtodevice_opt(&[]), None);
        assert_eq!(parse_bindtodevice_opt(b"\0wg0"), None);
        assert_eq!(parse_bindtodevice_opt(b"wg-vpn0\0extra"), Some("wg-vpn0"));
        assert_eq!(parse_bindtodevice_opt(b"lo"), Some("lo"));
        assert_eq!(parse_bindtodevice_opt(&[0xFF, 0xFE, 0]), None);
    }
}
