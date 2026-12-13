//! Windows `GetAdaptersAddresses`, `NotifyUnicastIpAddressChange`, LUID/GUID
//! mapping, and `IP_UNICAST_IF` / `IPV6_UNICAST_IF` socket binding.

use core::ffi::c_void;
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::windows::io::RawSocket;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceLuidToIndex, ConvertInterfaceNameToLuidW,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IN_ADDR, IN6_ADDR, IP_ADD_IFLIST, IP_GET_IFLIST, IP_IFLIST,
    IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_ADD_IFLIST, IPV6_GET_IFLIST, IPV6_IFLIST,
    IPV6_UNICAST_IF, SO_TYPE, SOCK_DGRAM, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_STORAGE,
    SOCKET, SOCKET_ERROR, SOL_SOCKET, WSAEINVAL, WSAGetLastError, bind, getsockname, getsockopt,
    setsockopt,
};

use crate::InterfaceIndex;
use crate::net::{
    InterfaceEventKind, OsInterfaceEvent, OsInterfaceInfo, SocketFamily, diff_interface_snapshots,
    find_network_interface, validate_interface_info, validate_interface_name,
};

pub fn if_nametoindex(name: &str) -> io::Result<InterfaceIndex> {
    validate_interface_name(name)?;
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    wide.push(0);
    // SAFETY: `NET_LUID_LH` is a C POD union where all-zeroes is valid.
    let mut luid: NET_LUID_LH = unsafe { core::mem::zeroed() };
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 string and `luid` is valid stack storage.
    let rc = unsafe { ConvertInterfaceNameToLuidW(wide.as_ptr(), &raw mut luid) };
    if rc == NO_ERROR {
        let mut idx: u32 = 0;
        // SAFETY: `luid` was populated by `ConvertInterfaceNameToLuidW` and `idx` is stack storage.
        let rc2 = unsafe { ConvertInterfaceLuidToIndex(&raw const luid, &raw mut idx) };
        if rc2 == NO_ERROR && idx != 0 {
            return Ok(InterfaceIndex(idx));
        }
    }

    if let Some(found) = find_network_interface(name)? {
        return Ok(found.index);
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("Windows network interface '{name}' not found"),
    ))
}

pub(crate) fn next_adapters_buf_bytes(current_bytes: usize, reported_size: u32) -> Option<usize> {
    const MAX_ADAPTERS_BUF_BYTES: usize = 16 * 1024 * 1024;
    let reported = usize::try_from(reported_size).ok()?;
    let grown = current_bytes.saturating_mul(2).max(reported).max(32 * 1024);
    if grown > MAX_ADAPTERS_BUF_BYTES || grown <= current_bytes {
        return None;
    }
    let aligned_words = grown.div_ceil(8);
    let aligned_bytes = aligned_words.checked_mul(8)?;
    if aligned_bytes > MAX_ADAPTERS_BUF_BYTES {
        return None;
    }
    Some(aligned_bytes)
}

pub fn list_network_interfaces() -> io::Result<Vec<OsInterfaceInfo>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u64> = vec![0_u64; usize::try_from(size).unwrap_or(32 * 1024).div_ceil(8)];

    let mut succeeded = false;
    for _ in 0..8_u8 {
        // SAFETY: `buf` is 8-byte aligned writable buffer of `size` bytes matching `IP_ADAPTER_ADDRESSES_LH` alignment.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                core::ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &raw mut size,
            )
        };
        if rc == NO_ERROR {
            succeeded = true;
            break;
        }
        if rc == ERROR_BUFFER_OVERFLOW {
            let current_bytes = buf.len().saturating_mul(8);
            let Some(next_bytes) = next_adapters_buf_bytes(current_bytes, size) else {
                return Err(io::Error::from_raw_os_error(
                    i32::try_from(ERROR_BUFFER_OVERFLOW).unwrap_or(111),
                ));
            };
            buf.resize(next_bytes.div_ceil(8), 0_u64);
            size = u32::try_from(buf.len().saturating_mul(8)).unwrap_or(u32::MAX);
            continue;
        }
        return Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(1)));
    }
    if !succeeded {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(ERROR_BUFFER_OVERFLOW).unwrap_or(111),
        ));
    }

    if size == 0 {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut guard = 0_usize;
    while !cur.is_null() && guard < 4096 {
        guard = guard.saturating_add(1);
        // SAFETY: `cur` points to a valid `IP_ADAPTER_ADDRESSES_LH` entry inside `buf` returned by `GetAdaptersAddresses`.
        let adapter: &IP_ADAPTER_ADDRESSES_LH = unsafe { &*cur };
        // SAFETY: `Anonymous1.Anonymous` is the standard Windows `Length`+`IfIndex` union arm.
        let if_index_v4 = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        let index = if if_index_v4 != 0 {
            if_index_v4
        } else {
            adapter.Ipv6IfIndex
        };
        if index == 0 {
            cur = adapter.Next;
            continue;
        }

        // SAFETY: `Luid.Value` reads the 64-bit `NET_LUID` integer arm.
        let luid_val = unsafe { adapter.Luid.Value };
        // SAFETY: `AdapterName` is a NUL-terminated ANSI adapter GUID string or null.
        let os_guid = unsafe { cstr_ptr_to_string(adapter.AdapterName.cast_const()) };
        // SAFETY: `FriendlyName` is a NUL-terminated UTF-16 string or null.
        let friendly = unsafe { pwstr_to_string(adapter.FriendlyName.cast_const()) };
        let name = if !friendly.is_empty() {
            friendly
        } else {
            os_guid.clone().unwrap_or_else(|| format!("if-{index}"))
        };

        let is_up = adapter.OperStatus == IfOperStatusUp;
        let mut ipv4_addrs = Vec::new();
        let mut ipv6_addrs = Vec::new();
        let mut uc = adapter.FirstUnicastAddress;
        let mut uc_guard = 0_usize;
        while !uc.is_null() && uc_guard < 1024 {
            uc_guard = uc_guard.saturating_add(1);
            // SAFETY: `uc` points to a valid `IP_ADAPTER_UNICAST_ADDRESS_LH` inside `buf`.
            let entry = unsafe { &*uc };
            if let Some(ip) =
                // SAFETY: `entry.Address` carries a kernel-populated `SOCKADDR` pointer and byte length.
                unsafe {
                    sockaddr_to_ip(entry.Address.lpSockaddr, entry.Address.iSockaddrLength)
                }
            {
                match ip {
                    IpAddr::V4(v4) if !ipv4_addrs.contains(&v4) => ipv4_addrs.push(v4),
                    IpAddr::V6(v6) if !ipv6_addrs.contains(&v6) => ipv6_addrs.push(v6),
                    _ => {}
                }
            }
            uc = entry.Next;
        }

        let mut dns_servers = Vec::new();
        let mut dns = adapter.FirstDnsServerAddress;
        let mut dns_guard = 0_usize;
        while !dns.is_null() && dns_guard < 256 {
            dns_guard = dns_guard.saturating_add(1);
            // SAFETY: `dns` points to a valid `IP_ADAPTER_DNS_SERVER_ADDRESS_XP` inside `buf`.
            let entry = unsafe { &*dns };
            if let Some(ip) =
                // SAFETY: `entry.Address` carries a kernel-populated `SOCKADDR` pointer and byte length.
                unsafe {
                    sockaddr_to_ip(entry.Address.lpSockaddr, entry.Address.iSockaddrLength)
                }
                && !dns_servers.contains(&ip)
            {
                dns_servers.push(ip);
            }
            dns = entry.Next;
        }

        out.push(OsInterfaceInfo {
            index: InterfaceIndex(index),
            name,
            is_up,
            ipv4_addrs,
            ipv6_addrs,
            dns_servers,
            os_luid: Some(luid_val),
            os_guid,
        });

        cur = adapter.Next;
    }

    out.sort_by_key(|i| i.index.0);
    Ok(out)
}

unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0_usize;
    while len < 1024 {
        // SAFETY: Caller guarantees `ptr` is a NUL-terminated UTF-16 string; we stop at NUL or 1024 units.
        let ch = unsafe { *ptr.add(len) };
        if ch == 0 {
            break;
        }
        len = len.saturating_add(1);
    }
    // SAFETY: `ptr` has `len` valid initialized `u16` elements before NUL.
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

unsafe fn cstr_ptr_to_string(ptr: *const u8) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0_usize;
    while len < 256 {
        // SAFETY: Caller guarantees `ptr` is NUL-terminated ANSI; we stop at NUL or 256 bytes.
        let b = unsafe { *ptr.add(len) };
        if b == 0 {
            break;
        }
        len = len.saturating_add(1);
    }
    // SAFETY: `ptr` has `len` valid initialized bytes before NUL.
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf8_lossy(slice).into_owned())
}

unsafe fn sockaddr_to_ip(ptr: *const SOCKADDR, len: i32) -> Option<IpAddr> {
    if ptr.is_null() || len < 2 {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len >= 2` bytes (`sa_family` is a 2-byte `u16`).
    let sa_family = unsafe { ptr.cast::<u16>().read_unaligned() };
    let len_usize = usize::try_from(len).ok()?;
    if sa_family == AF_INET {
        if len_usize < core::mem::size_of::<SOCKADDR_IN>() {
            return None;
        }
        // SAFETY: `sa_family == AF_INET` and `len >= size_of::<SOCKADDR_IN>()` guarantees initialized `SOCKADDR_IN`.
        let sin = unsafe { ptr.cast::<SOCKADDR_IN>().read_unaligned() };
        // SAFETY: `S_un.S_addr` reads the 4-byte IPv4 field in network byte order.
        let raw_addr = unsafe { sin.sin_addr.S_un.S_addr };
        Some(IpAddr::V4(Ipv4Addr::from(raw_addr.to_ne_bytes())))
    } else if sa_family == AF_INET6 {
        if len_usize < core::mem::size_of::<SOCKADDR_IN6>() {
            return None;
        }
        // SAFETY: `sa_family == AF_INET6` and `len >= size_of::<SOCKADDR_IN6>()` guarantees initialized `SOCKADDR_IN6`.
        let sin6 = unsafe { ptr.cast::<SOCKADDR_IN6>().read_unaligned() };
        // SAFETY: `u.Byte` reads the 16-byte IPv6 address array.
        let octets = unsafe { sin6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(octets)))
    } else {
        None
    }
}

fn raw_socket_to_winsock(sock: RawSocket) -> io::Result<SOCKET> {
    SOCKET::try_from(sock)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SOCKET handle"))
}

fn last_wsa_error() -> io::Error {
    // SAFETY: `WSAGetLastError` reads thread-local Winsock error status.
    let code = unsafe { WSAGetLastError() };
    io::Error::from_raw_os_error(code)
}

pub fn bind_raw_socket_to_interface(
    sock: RawSocket,
    iface: &OsInterfaceInfo,
    family: SocketFamily,
) -> io::Result<()> {
    validate_interface_info(iface)?;
    let ws = raw_socket_to_winsock(sock)?;

    let mut sock_type: i32 = 0;
    let mut opt_len: i32 = i32::try_from(core::mem::size_of::<i32>()).unwrap_or(4);
    // SAFETY: `ws` is a valid Winsock socket and `sock_type`/`opt_len` are valid 4-byte stack storage.
    let type_rc = unsafe {
        getsockopt(
            ws,
            SOL_SOCKET,
            SO_TYPE,
            (&raw mut sock_type).cast::<u8>(),
            &raw mut opt_len,
        )
    };
    if type_rc == SOCKET_ERROR || opt_len < 4 {
        return Err(last_wsa_error());
    }
    let is_dgram = sock_type == SOCK_DGRAM;

    match family {
        SocketFamily::Ipv4 => {
            // Winsock `IP_UNICAST_IF` expects network byte order (`htonl`).
            let net_idx = iface.index.0.to_be();
            // SAFETY: `ws` is a valid Winsock socket and `net_idx` is 4-byte stack storage.
            let rc = unsafe {
                setsockopt(
                    ws,
                    IPPROTO_IP,
                    IP_UNICAST_IF,
                    (&raw const net_idx).cast::<u8>(),
                    4,
                )
            };
            if rc == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            if is_dgram {
                let enable: u32 = 1;
                let host_idx: u32 = iface.index.0;
                // SAFETY: `ws` is a valid UDP socket; `IP_IFLIST` enables strict receive filtering.
                let rc_iflist = unsafe {
                    setsockopt(
                        ws,
                        IPPROTO_IP,
                        IP_IFLIST,
                        (&raw const enable).cast::<u8>(),
                        4,
                    )
                };
                if rc_iflist == SOCKET_ERROR {
                    return Err(last_wsa_error());
                }
                // SAFETY: `ws` is a valid UDP socket; `IP_ADD_IFLIST` takes `IF_INDEX` (`DWORD`) in host order.
                let rc_add = unsafe {
                    setsockopt(
                        ws,
                        IPPROTO_IP,
                        IP_ADD_IFLIST,
                        (&raw const host_idx).cast::<u8>(),
                        4,
                    )
                };
                if rc_add == SOCKET_ERROR {
                    return Err(last_wsa_error());
                }
            }
        }
        SocketFamily::Ipv6 => {
            // Winsock `IPV6_UNICAST_IF` expects host byte order.
            let host_idx = iface.index.0;
            // SAFETY: `ws` is a valid Winsock socket and `host_idx` is 4-byte stack storage.
            let rc = unsafe {
                setsockopt(
                    ws,
                    IPPROTO_IPV6,
                    IPV6_UNICAST_IF,
                    (&raw const host_idx).cast::<u8>(),
                    4,
                )
            };
            if rc == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            if is_dgram {
                let enable: u32 = 1;
                // SAFETY: `ws` is a valid IPv6 UDP socket; `IPV6_IFLIST` enables strict receive filtering.
                let rc_iflist = unsafe {
                    setsockopt(
                        ws,
                        IPPROTO_IPV6,
                        IPV6_IFLIST,
                        (&raw const enable).cast::<u8>(),
                        4,
                    )
                };
                if rc_iflist == SOCKET_ERROR {
                    return Err(last_wsa_error());
                }
                // SAFETY: `ws` is a valid IPv6 UDP socket; `IPV6_ADD_IFLIST` takes `IF_INDEX` (`DWORD`) in host order.
                let rc_add = unsafe {
                    setsockopt(
                        ws,
                        IPPROTO_IPV6,
                        IPV6_ADD_IFLIST,
                        (&raw const host_idx).cast::<u8>(),
                        4,
                    )
                };
                if rc_add == SOCKET_ERROR {
                    return Err(last_wsa_error());
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_windows_iflist_bytes(raw: &[u8], expected_idx: u32) -> io::Result<()> {
    if raw.is_empty() || !raw.len().is_multiple_of(4) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket interface filter list is empty or malformed",
        ));
    }
    let count = raw.len().checked_div(4).unwrap_or(0);
    if count != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("socket interface filter list must contain exactly 1 interface, found {count}"),
        ));
    }
    let Some(bytes) = raw.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok()) else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket interface filter list truncated",
        ));
    };
    let found_idx = u32::from_ne_bytes(bytes);
    if found_idx != expected_idx {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "socket interface filter list mismatch: bound to {found_idx}, expected {expected_idx}"
            ),
        ));
    }
    Ok(())
}

fn getsockopt_u32_win(ws: SOCKET, level: i32, optname: i32) -> io::Result<u32> {
    let mut val: u32 = 0;
    let mut opt_len: i32 = i32::try_from(core::mem::size_of::<u32>()).unwrap_or(4);
    // SAFETY: `ws` is a valid Winsock socket and `val`/`opt_len` are valid 4-byte stack storage.
    let rc = unsafe {
        getsockopt(
            ws,
            level,
            optname,
            (&raw mut val).cast::<u8>(),
            &raw mut opt_len,
        )
    };
    if rc == SOCKET_ERROR || opt_len < 4 {
        return Err(last_wsa_error());
    }
    Ok(val)
}

pub fn verify_raw_socket_bound_to_interface(
    sock: RawSocket,
    iface: &OsInterfaceInfo,
    family: SocketFamily,
) -> io::Result<()> {
    validate_interface_info(iface)?;
    let ws = raw_socket_to_winsock(sock)?;

    let mut sock_type: i32 = 0;
    let mut type_len: i32 = i32::try_from(core::mem::size_of::<i32>()).unwrap_or(4);
    // SAFETY: `ws` is a valid Winsock socket and `sock_type`/`type_len` are valid 4-byte stack storage.
    let type_rc = unsafe {
        getsockopt(
            ws,
            SOL_SOCKET,
            SO_TYPE,
            (&raw mut sock_type).cast::<u8>(),
            &raw mut type_len,
        )
    };
    if type_rc == SOCKET_ERROR || type_len < 4 {
        return Err(last_wsa_error());
    }
    let is_dgram = sock_type == SOCK_DGRAM;

    let (level, uif_opt, iflist_opt, get_iflist_opt) = match family {
        SocketFamily::Ipv4 => (IPPROTO_IP, IP_UNICAST_IF, IP_IFLIST, IP_GET_IFLIST),
        SocketFamily::Ipv6 => (IPPROTO_IPV6, IPV6_UNICAST_IF, IPV6_IFLIST, IPV6_GET_IFLIST),
    };

    // Winsock setsockopt(IP_UNICAST_IF) takes network byte order (`to_be()`), whereas
    // getsockopt(IP_UNICAST_IF) returns host byte order (`iface.index.0`), matching Probe H.
    let bound_idx = getsockopt_u32_win(ws, level, uif_opt)?;
    if bound_idx != iface.index.0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "socket unicast interface mismatch: bound to {bound_idx}, expected {} ('{}')",
                iface.index.0, iface.name
            ),
        ));
    }

    if is_dgram {
        let iflist_enabled = getsockopt_u32_win(ws, level, iflist_opt)?;
        if iflist_enabled == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "UDP socket lacks strict IP_IFLIST/IPV6_IFLIST receive filtering for '{}'",
                    iface.name
                ),
            ));
        }
        let mut list_buf = [0_u8; 64];
        let mut list_len = i32::try_from(list_buf.len()).unwrap_or(64);
        // SAFETY: `ws` is a valid Winsock UDP socket and `list_buf` has `list_len` writable bytes.
        let rc = unsafe {
            getsockopt(
                ws,
                level,
                get_iflist_opt,
                list_buf.as_mut_ptr(),
                &raw mut list_len,
            )
        };
        if rc == SOCKET_ERROR {
            let err = last_wsa_error();
            if err.raw_os_error() == Some(WSAEINVAL) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "UDP socket interface filter list unavailable for '{}'",
                        iface.name
                    ),
                ));
            }
            return Err(err);
        }
        let actual_len = usize::try_from(list_len).unwrap_or(0).min(list_buf.len());
        let slice = list_buf.get(..actual_len).unwrap_or(&[]);
        verify_windows_iflist_bytes(slice, iface.index.0)?;
    }

    Ok(())
}

pub fn bind_raw_sockaddr(sock: RawSocket, addr: SocketAddr) -> io::Result<()> {
    let ws = raw_socket_to_winsock(sock)?;
    match addr {
        SocketAddr::V4(v4) => {
            let mut in_addr = IN_ADDR::default();
            in_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
            let sin = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: v4.port().to_be(),
                sin_addr: in_addr,
                sin_zero: [0_i8; 8],
            };
            let len = i32::try_from(core::mem::size_of::<SOCKADDR_IN>()).unwrap_or(16);
            // SAFETY: `ws` is a valid Winsock socket and `sin` is initialized for `len` bytes.
            let rc = unsafe { bind(ws, (&raw const sin).cast::<SOCKADDR>(), len) };
            if rc == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            Ok(())
        }
        SocketAddr::V6(v6) => {
            let mut in6_addr = IN6_ADDR::default();
            in6_addr.u.Byte = v6.ip().octets();
            let mut sin6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: in6_addr,
                ..SOCKADDR_IN6::default()
            };
            sin6.Anonymous.sin6_scope_id = v6.scope_id();
            let len = i32::try_from(core::mem::size_of::<SOCKADDR_IN6>()).unwrap_or(28);
            // SAFETY: `ws` is a valid Winsock socket and `sin6` is initialized for `len` bytes.
            let rc = unsafe { bind(ws, (&raw const sin6).cast::<SOCKADDR>(), len) };
            if rc == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            Ok(())
        }
    }
}

pub fn socket_local_addr_raw(sock: RawSocket) -> io::Result<SocketAddr> {
    let ws = raw_socket_to_winsock(sock)?;
    let mut storage = SOCKADDR_STORAGE::default();
    let mut len = i32::try_from(core::mem::size_of::<SOCKADDR_STORAGE>()).unwrap_or(128);
    // SAFETY: `ws` is a valid Winsock socket and `storage` has `len` writable bytes.
    let rc = unsafe { getsockname(ws, (&raw mut storage).cast::<SOCKADDR>(), &raw mut len) };
    if rc == SOCKET_ERROR {
        return Err(last_wsa_error());
    }
    let len_usize = usize::try_from(len).unwrap_or(0);
    if storage.ss_family == AF_INET {
        if len_usize < core::mem::size_of::<SOCKADDR_IN>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated SOCKADDR_IN",
            ));
        }
        // SAFETY: `ss_family == AF_INET` and `len_usize >= size_of::<SOCKADDR_IN>()`.
        let sin = unsafe { (&raw const storage).cast::<SOCKADDR_IN>().read_unaligned() };
        // SAFETY: `S_un.S_addr` reads the 4-byte IPv4 octets.
        let raw_ip = unsafe { sin.sin_addr.S_un.S_addr };
        let ip = Ipv4Addr::from(raw_ip.to_ne_bytes());
        let port = u16::from_be(sin.sin_port);
        Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    } else if storage.ss_family == AF_INET6 {
        if len_usize < core::mem::size_of::<SOCKADDR_IN6>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated SOCKADDR_IN6",
            ));
        }
        // SAFETY: `ss_family == AF_INET6` and `len_usize >= size_of::<SOCKADDR_IN6>()`.
        let sin6 = unsafe { (&raw const storage).cast::<SOCKADDR_IN6>().read_unaligned() };
        // SAFETY: `u.Byte` reads the 16-byte IPv6 octets.
        let octets = unsafe { sin6.sin6_addr.u.Byte };
        // SAFETY: `Anonymous.sin6_scope_id` reads the 32-bit IPv6 scope id.
        let scope_id = unsafe { sin6.Anonymous.sin6_scope_id };
        let ip = Ipv6Addr::from(octets);
        let port = u16::from_be(sin6.sin6_port);
        Ok(SocketAddr::V6(SocketAddrV6::new(
            ip,
            port,
            sin6.sin6_flowinfo,
            scope_id,
        )))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported Winsock ss_family {}", storage.ss_family),
        ))
    }
}

enum WatcherSignal {
    InterfaceOrAddress,
    Route {
        index: Option<InterfaceIndex>,
        is_default_route: bool,
    },
    Stop,
}

struct NotifyContext {
    tx: mpsc::Sender<WatcherSignal>,
}

fn classify_windows_route_row(row: &MIB_IPFORWARD_ROW2) -> (Option<InterfaceIndex>, bool) {
    let index = InterfaceIndex::new(row.InterfaceIndex);
    let is_default_route = row.DestinationPrefix.PrefixLength <= 1;
    (index, is_default_route)
}

unsafe extern "system" fn unicast_change_callback(
    callercontext: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    if callercontext.is_null() {
        return;
    }
    // SAFETY: `callercontext` was created from `Box::into_raw` and remains live until
    // `CancelMibChangeNotify2` completes in `PlatformWatcher::drop`.
    let ctx = unsafe { &*(callercontext.cast::<NotifyContext>()) };
    let _ = ctx.tx.send(WatcherSignal::InterfaceOrAddress);
}

unsafe extern "system" fn ip_interface_change_callback(
    callercontext: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    if callercontext.is_null() {
        return;
    }
    // SAFETY: `callercontext` remains live until `CancelMibChangeNotify2` completes in `Drop`.
    let ctx = unsafe { &*(callercontext.cast::<NotifyContext>()) };
    let _ = ctx.tx.send(WatcherSignal::InterfaceOrAddress);
}

unsafe extern "system" fn route_change_callback(
    callercontext: *const c_void,
    row: *const MIB_IPFORWARD_ROW2,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    if callercontext.is_null() {
        return;
    }
    // SAFETY: `callercontext` remains live until `CancelMibChangeNotify2` completes in `Drop`.
    let ctx = unsafe { &*(callercontext.cast::<NotifyContext>()) };
    let (index, is_default_route) = if row.is_null() {
        // Fail closed when IP Helper elides the row pointer (coalesced or initial event).
        (None, true)
    } else {
        // SAFETY: Non-null `row` points to a live `MIB_IPFORWARD_ROW2` for the duration of the callback.
        let r = unsafe { &*row };
        classify_windows_route_row(r)
    };
    let _ = ctx.tx.send(WatcherSignal::Route {
        index,
        is_default_route,
    });
}

pub struct PlatformWatcher {
    unicast_handle: HANDLE,
    iface_handle: HANDLE,
    route_handle: HANDLE,
    context_ptr: *mut NotifyContext,
    sig_tx: mpsc::Sender<WatcherSignal>,
    thread: Option<JoinHandle<()>>,
}

// SAFETY: Notification handles and `context_ptr` are synchronized via `CancelMibChangeNotify2` on drop.
unsafe impl Send for PlatformWatcher {}

struct NotifyRegistrationGuard {
    unicast_handle: HANDLE,
    iface_handle: HANDLE,
    route_handle: HANDLE,
    context_ptr: *mut NotifyContext,
}

impl NotifyRegistrationGuard {
    fn defuse(mut self) -> (HANDLE, HANDLE, HANDLE, *mut NotifyContext) {
        let out = (
            self.unicast_handle,
            self.iface_handle,
            self.route_handle,
            self.context_ptr,
        );
        self.unicast_handle = core::ptr::null_mut();
        self.iface_handle = core::ptr::null_mut();
        self.route_handle = core::ptr::null_mut();
        self.context_ptr = core::ptr::null_mut();
        out
    }
}

impl Drop for NotifyRegistrationGuard {
    fn drop(&mut self) {
        for handle in [
            &mut self.route_handle,
            &mut self.iface_handle,
            &mut self.unicast_handle,
        ] {
            if !handle.is_null() {
                // SAFETY: Each registered handle is cancelled before reclaiming `context_ptr`.
                unsafe {
                    let _ = CancelMibChangeNotify2(*handle);
                }
                *handle = core::ptr::null_mut();
            }
        }
        if !self.context_ptr.is_null() {
            // SAFETY: All IP-Helper callbacks were cancelled above; `context_ptr` is uniquely owned.
            unsafe {
                drop(Box::from_raw(self.context_ptr));
            }
            self.context_ptr = core::ptr::null_mut();
        }
    }
}

impl PlatformWatcher {
    pub fn spawn(out_tx: mpsc::Sender<OsInterfaceEvent>) -> io::Result<Self> {
        let (sig_tx, sig_rx) = mpsc::channel();
        let initial = list_network_interfaces()?;

        let ctx = Box::new(NotifyContext { tx: sig_tx.clone() });
        let mut guard = NotifyRegistrationGuard {
            unicast_handle: core::ptr::null_mut(),
            iface_handle: core::ptr::null_mut(),
            route_handle: core::ptr::null_mut(),
            context_ptr: Box::into_raw(ctx),
        };

        // SAFETY: `guard.context_ptr` points to live heap `NotifyContext`; `NotifyRegistrationGuard`
        // cancels any registered handles via `CancelMibChangeNotify2` before freeing `context_ptr`.
        let rc_unicast = unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(unicast_change_callback),
                guard.context_ptr.cast::<c_void>(),
                false,
                &raw mut guard.unicast_handle,
            )
        };
        if rc_unicast != NO_ERROR {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(rc_unicast).unwrap_or(1),
            ));
        }

        // SAFETY: `guard.context_ptr` remains live until all registered handles are cancelled.
        let rc_iface = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(ip_interface_change_callback),
                guard.context_ptr.cast::<c_void>(),
                false,
                &raw mut guard.iface_handle,
            )
        };
        if rc_iface != NO_ERROR {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(rc_iface).unwrap_or(1),
            ));
        }

        // SAFETY: `guard.context_ptr` remains live until all registered handles are cancelled.
        let rc_route = unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(route_change_callback),
                guard.context_ptr.cast::<c_void>(),
                false,
                &raw mut guard.route_handle,
            )
        };
        if rc_route != NO_ERROR {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(rc_route).unwrap_or(1),
            ));
        }

        let thread = thread::Builder::new()
            .name("bt-sys-win-ipwatch".to_owned())
            .spawn(move || {
                watch_loop(sig_rx, out_tx, initial);
            })?;

        let (unicast_handle, iface_handle, route_handle, context_ptr) = guard.defuse();
        Ok(Self {
            unicast_handle,
            iface_handle,
            route_handle,
            context_ptr,
            sig_tx,
            thread: Some(thread),
        })
    }
}

impl Drop for PlatformWatcher {
    fn drop(&mut self) {
        for handle in [
            &mut self.route_handle,
            &mut self.iface_handle,
            &mut self.unicast_handle,
        ] {
            if !handle.is_null() {
                // SAFETY: Each handle was registered via `Notify*`; `CancelMibChangeNotify2` waits
                // for any in-flight callbacks to finish before returning.
                unsafe {
                    let _ = CancelMibChangeNotify2(*handle);
                }
                *handle = core::ptr::null_mut();
            }
        }
        let _ = self.sig_tx.send(WatcherSignal::Stop);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        if !self.context_ptr.is_null() {
            // SAFETY: All `CancelMibChangeNotify2` calls have completed so no callback references `context_ptr`.
            unsafe {
                drop(Box::from_raw(self.context_ptr));
            }
            self.context_ptr = core::ptr::null_mut();
        }
    }
}

fn watch_loop(
    sig_rx: mpsc::Receiver<WatcherSignal>,
    out_tx: mpsc::Sender<OsInterfaceEvent>,
    mut prev_snapshot: Vec<OsInterfaceInfo>,
) {
    while let Ok(sig) = sig_rx.recv() {
        let mut route_events: BTreeSet<(Option<InterfaceIndex>, bool)> = BTreeSet::new();
        match sig {
            WatcherSignal::Stop => break,
            WatcherSignal::InterfaceOrAddress => {}
            WatcherSignal::Route {
                index,
                is_default_route,
            } => {
                let _ = route_events.insert((index, is_default_route));
            }
        }
        // Drain coalesced notifications before re-querying.
        while let Ok(extra) = sig_rx.try_recv() {
            match extra {
                WatcherSignal::Stop => return,
                WatcherSignal::InterfaceOrAddress => {}
                WatcherSignal::Route {
                    index,
                    is_default_route,
                } => {
                    let _ = route_events.insert((index, is_default_route));
                }
            }
        }
        match list_network_interfaces() {
            Ok(next_snapshot) => {
                let diffs = diff_interface_snapshots(&prev_snapshot, &next_snapshot);
                for (kind, interface_name, index) in diffs {
                    let _ = out_tx.send(OsInterfaceEvent {
                        kind,
                        interface_name,
                        index,
                        snapshot: next_snapshot.clone(),
                    });
                }
                for (index, is_default_route) in route_events {
                    let _ = out_tx.send(OsInterfaceEvent {
                        kind: InterfaceEventKind::RouteChanged {
                            index,
                            is_default_route,
                        },
                        interface_name: None,
                        index,
                        snapshot: next_snapshot.clone(),
                    });
                }
                prev_snapshot = next_snapshot;
            }
            Err(_) => {
                let _ = out_tx.send(OsInterfaceEvent {
                    kind: InterfaceEventKind::WatcherError,
                    interface_name: None,
                    index: None,
                    snapshot: Vec::new(),
                });
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_sockaddr_to_ip_avoids_oob_reads_and_validates_lengths() {
        // Exact 2-byte allocation with `len == 2` and `AF_INET` must NOT read 16 bytes.
        let tiny_v4 = AF_INET.to_ne_bytes();
        let tiny_v4_res =
            // SAFETY: `tiny_v4` is a live 2-byte buffer matching `len = 2`.
            unsafe { sockaddr_to_ip(tiny_v4.as_ptr().cast::<SOCKADDR>(), 2) };
        assert_eq!(tiny_v4_res, None);

        let tiny_unknown = 99_u16.to_ne_bytes();
        let tiny_unknown_res =
            // SAFETY: `tiny_unknown` is a live 2-byte buffer matching `len = 2`.
            unsafe { sockaddr_to_ip(tiny_unknown.as_ptr().cast::<SOCKADDR>(), 2) };
        assert_eq!(tiny_unknown_res, None);
        let tiny_v4_short_res =
            // SAFETY: `len = 1 < 2` rejects cleanly without dereferencing.
            unsafe { sockaddr_to_ip(tiny_v4.as_ptr().cast::<SOCKADDR>(), 1) };
        assert_eq!(tiny_v4_short_res, None);
        // SAFETY: Null pointer returns `None`.
        assert_eq!(unsafe { sockaddr_to_ip(core::ptr::null(), 16) }, None);

        let mut in_addr = IN_ADDR::default();
        in_addr.S_un.S_addr = u32::from_ne_bytes([10, 8, 0, 2]);
        let sin = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: in_addr,
            sin_zero: [0; 8],
        };
        let v4_len = i32::try_from(core::mem::size_of::<SOCKADDR_IN>()).unwrap_or(16);
        let sin_res =
            // SAFETY: `sin` is a full initialized `SOCKADDR_IN` of `v4_len` bytes.
            unsafe { sockaddr_to_ip((&raw const sin).cast::<SOCKADDR>(), v4_len) };
        assert_eq!(sin_res, Some(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2))));

        let mut in6_addr = IN6_ADDR::default();
        in6_addr.u.Byte = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
        let sin6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: in6_addr,
            ..SOCKADDR_IN6::default()
        };
        let v6_len = i32::try_from(core::mem::size_of::<SOCKADDR_IN6>()).unwrap_or(28);
        let sin6_res =
            // SAFETY: `sin6` is a full initialized `SOCKADDR_IN6` of `v6_len` bytes.
            unsafe { sockaddr_to_ip((&raw const sin6).cast::<SOCKADDR>(), v6_len) };
        assert_eq!(
            sin6_res,
            Some(IpAddr::V6(Ipv6Addr::from([
                0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7
            ])))
        );
    }

    #[test]
    fn miri_next_adapters_buf_bytes_grows_monotonically_and_caps() {
        assert_eq!(next_adapters_buf_bytes(32 * 1024, 48_000), Some(64 * 1024));
        assert_eq!(next_adapters_buf_bytes(32 * 1024, 90_000), Some(90_000));
        // Unaligned reported size rounds up to 8-byte boundary.
        assert_eq!(next_adapters_buf_bytes(32 * 1024, 90_001), Some(90_008));
        // Exceeding 16 MiB cap fails cleanly instead of looping or returning empty Ok.
        assert_eq!(
            next_adapters_buf_bytes(16 * 1024 * 1024, 32 * 1024 * 1024),
            None
        );
    }

    #[test]
    fn classify_windows_route_row_detects_default_and_scoped_routes() {
        use windows_sys::Win32::NetworkManagement::IpHelper::IP_ADDRESS_PREFIX;

        let default_row = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: 12,
            DestinationPrefix: IP_ADDRESS_PREFIX {
                PrefixLength: 0,
                ..IP_ADDRESS_PREFIX::default()
            },
            ..MIB_IPFORWARD_ROW2::default()
        };
        assert_eq!(
            classify_windows_route_row(&default_row),
            (Some(InterfaceIndex(12)), true)
        );

        let scoped_row = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: 7,
            DestinationPrefix: IP_ADDRESS_PREFIX {
                PrefixLength: 24,
                ..IP_ADDRESS_PREFIX::default()
            },
            ..MIB_IPFORWARD_ROW2::default()
        };
        assert_eq!(
            classify_windows_route_row(&scoped_row),
            (Some(InterfaceIndex(7)), false)
        );

        let zero_iface_row = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: 0,
            DestinationPrefix: IP_ADDRESS_PREFIX {
                PrefixLength: 128,
                ..IP_ADDRESS_PREFIX::default()
            },
            ..MIB_IPFORWARD_ROW2::default()
        };
        assert_eq!(classify_windows_route_row(&zero_iface_row), (None, false));
    }

    #[test]
    fn miri_verify_windows_iflist_bytes_enforces_exact_single_match() {
        assert!(verify_windows_iflist_bytes(&15_u32.to_ne_bytes(), 15).is_ok());

        let Err(mismatch) = verify_windows_iflist_bytes(&7_u32.to_ne_bytes(), 15) else {
            panic!("wrong ifIndex must fail PermissionDenied");
        };
        assert_eq!(mismatch.kind(), io::ErrorKind::PermissionDenied);

        let Err(empty) = verify_windows_iflist_bytes(&[], 15) else {
            panic!("empty iflist must fail PermissionDenied");
        };
        assert_eq!(empty.kind(), io::ErrorKind::PermissionDenied);

        let Err(malformed) = verify_windows_iflist_bytes(&[1, 2, 3], 15) else {
            panic!("non-multiple-of-4 iflist must fail PermissionDenied");
        };
        assert_eq!(malformed.kind(), io::ErrorKind::PermissionDenied);

        let mut two = Vec::new();
        two.extend_from_slice(&15_u32.to_ne_bytes());
        two.extend_from_slice(&43_u32.to_ne_bytes());
        let Err(multi) = verify_windows_iflist_bytes(&two, 15) else {
            panic!("multi-entry iflist must fail PermissionDenied");
        };
        assert_eq!(multi.kind(), io::ErrorKind::PermissionDenied);
    }
}
