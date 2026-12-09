//! Empirical Windows `IP_UNICAST_IF` / `IPV6_UNICAST_IF` live-drop probe.
//!
//! Tests what Windows Winsock sockets bound with `IP_UNICAST_IF` (with or without source-IP
//! `bind()`) actually do when the target interface is disconnected/down, non-existent, lacks a
//! default route, or drops mid-flight.
//!
//! Standalone zero-dependency binary linking `ws2_32` and `iphlpapi` directly.

fn main() {
    #[cfg(not(windows))]
    {
        eprintln!("windows_live_drop is Windows-only.");
        std::process::exit(0);
    }

    #[cfg(windows)]
    {
        let code = win::run();
        std::process::exit(code);
    }
}

#[cfg(windows)]
mod win {
    use std::io::{self, Write};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const SOCK_STREAM: i32 = 1;
    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IPPROTO_TCP: i32 = 6;
    const IPPROTO_UDP: i32 = 17;
    const IP_IFLIST: i32 = 28;
    const IP_ADD_IFLIST: i32 = 29;
    const IP_UNICAST_IF: i32 = 31;
    const IP_GET_IFLIST: i32 = 33;
    const IPV6_V6ONLY: i32 = 27;
    const IPV6_IFLIST: i32 = 28;
    const IPV6_ADD_IFLIST: i32 = 29;
    const IPV6_UNICAST_IF: i32 = 31;
    const IPV6_GET_IFLIST: i32 = 33;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_ERROR: i32 = 0x1007;
    const SO_RCVTIMEO: i32 = 0x1006;
    const FIONBIO: i32 = -2147195266i32; // 0x8004667E
    const INVALID_SOCKET: usize = usize::MAX;
    const SOCKET_ERROR: i32 = -1;
    const IF_OPER_STATUS_OPERATIONAL: i32 = 5;
    const MIB_IF_TYPE_LOOPBACK: u32 = 24;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WsaData {
        w_version: u16,
        w_high_version: u16,
        i_max_sockets: u16,
        i_max_udp_dg: u16,
        lp_vendor_info: *mut u8,
        sz_description: [u8; 257],
        sz_system_status: [u8; 129],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpAddrRow {
        dw_addr: u32,
        dw_index: u32,
        dw_mask: u32,
        dw_bcast_addr: u32,
        dw_reasm_size: u32,
        unused1: u16,
        w_type: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIfRow {
        wsz_name: [u16; 256],
        dw_index: u32,
        dw_type: u32,
        dw_mtu: u32,
        dw_speed: u32,
        dw_phys_addr_len: u32,
        b_phys_addr: [u8; 8],
        dw_admin_status: u32,
        dw_oper_status: i32,
        dw_last_change: u32,
        dw_in_octets: u32,
        dw_in_ucast_pkts: u32,
        dw_in_nucast_pkts: u32,
        dw_in_discards: u32,
        dw_in_errors: u32,
        dw_in_unknown_protos: u32,
        dw_out_octets: u32,
        dw_out_ucast_pkts: u32,
        dw_out_nucast_pkts: u32,
        dw_out_discards: u32,
        dw_out_errors: u32,
        dw_out_qlen: u32,
        dw_descr_len: u32,
        b_descr: [u8; 256],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct MibIpForwardRow {
        dw_forward_dest: u32,
        dw_forward_mask: u32,
        dw_forward_policy: u32,
        dw_forward_next_hop: u32,
        dw_forward_if_index: u32,
        dw_forward_type: u32,
        dw_forward_proto: u32,
        dw_forward_age: u32,
        dw_forward_next_hop_as: u32,
        dw_forward_metric1: u32,
        dw_forward_metric2: u32,
        dw_forward_metric3: u32,
        dw_forward_metric4: u32,
        dw_forward_metric5: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FdSet {
        fd_count: u32,
        fd_array: [usize; 64],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TimeVal {
        tv_sec: i32,
        tv_usec: i32,
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAStartup(version_requested: u16, wsa_data: *mut WsaData) -> i32;
        fn WSACleanup() -> i32;
        fn WSAGetLastError() -> i32;
        fn socket(af: i32, ty: i32, protocol: i32) -> usize;
        fn closesocket(s: usize) -> i32;
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn getsockopt(s: usize, level: i32, optname: i32, optval: *mut u8, optlen: *mut i32)
        -> i32;
        fn bind(s: usize, name: *const SockAddrIn, namelen: i32) -> i32;
        fn listen(s: usize, backlog: i32) -> i32;
        fn accept(s: usize, addr: *mut SockAddrIn, addrlen: *mut i32) -> usize;
        fn connect(s: usize, name: *const SockAddrIn, namelen: i32) -> i32;
        fn sendto(
            s: usize,
            buf: *const u8,
            len: i32,
            flags: i32,
            to: *const SockAddrIn,
            tolen: i32,
        ) -> i32;
        fn recvfrom(
            s: usize,
            buf: *mut u8,
            len: i32,
            flags: i32,
            from: *mut SockAddrIn,
            fromlen: *mut i32,
        ) -> i32;
        fn getsockname(s: usize, name: *mut SockAddrIn, namelen: *mut i32) -> i32;
        fn ioctlsocket(s: usize, cmd: i32, argp: *mut u32) -> i32;
        fn select(
            nfds: i32,
            readfds: *mut FdSet,
            writefds: *mut FdSet,
            exceptfds: *mut FdSet,
            timeout: *const TimeVal,
        ) -> i32;
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpAddrTable(p_ip_addr_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
        fn GetIfTable(p_if_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
        fn GetBestRoute(
            dw_dest_addr: u32,
            dw_source_addr: u32,
            p_best_route: *mut MibIpForwardRow,
        ) -> u32;
        fn if_nametoindex(interface_name: *const u8) -> u32;
    }

    struct OwnedSocket(usize);
    impl Drop for OwnedSocket {
        fn drop(&mut self) {
            if self.0 != INVALID_SOCKET {
                unsafe {
                    let _ = closesocket(self.0);
                }
            }
        }
    }

    #[derive(Clone, Debug)]
    struct DiscoveredIface {
        index: u32,
        ip: Option<Ipv4Addr>,
        oper_status: i32,
        is_up: bool,
        descr: String,
    }

    fn sockaddr_v4(ip: Ipv4Addr, port: u16) -> SockAddrIn {
        SockAddrIn {
            sin_family: AF_INET,
            sin_port: port.to_be(),
            sin_addr: u32::from_ne_bytes(ip.octets()),
            sin_zero: [0; 8],
        }
    }

    fn ip_from_sockaddr(sa: &SockAddrIn) -> (Ipv4Addr, u16) {
        (
            Ipv4Addr::from(sa.sin_addr.to_ne_bytes()),
            u16::from_be(sa.sin_port),
        )
    }

    fn getsockname_v4(s: usize) -> Result<(Ipv4Addr, u16), i32> {
        let mut sa = SockAddrIn::default();
        let mut len = core::mem::size_of::<SockAddrIn>() as i32;
        let rc = unsafe { getsockname(s, &raw mut sa, &raw mut len) };
        if rc == SOCKET_ERROR {
            Err(unsafe { WSAGetLastError() })
        } else {
            Ok(ip_from_sockaddr(&sa))
        }
    }

    fn get_so_error(s: usize) -> i32 {
        let mut err: i32 = 0;
        let mut len = core::mem::size_of::<i32>() as i32;
        let rc = unsafe {
            getsockopt(
                s,
                SOL_SOCKET,
                SO_ERROR,
                (&raw mut err).cast::<u8>(),
                &raw mut len,
            )
        };
        if rc == SOCKET_ERROR {
            unsafe { WSAGetLastError() }
        } else {
            err
        }
    }

    fn set_ip_unicast_if(s: usize, if_index: u32) -> Result<(), i32> {
        // Matches bt-sys/src/net_windows.rs: IP_UNICAST_IF expects network byte order (`to_be()`).
        let net_idx = if_index.to_be();
        let rc = unsafe {
            setsockopt(
                s,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&raw const net_idx).cast::<u8>(),
                4,
            )
        };
        if rc == SOCKET_ERROR {
            Err(unsafe { WSAGetLastError() })
        } else {
            Ok(())
        }
    }

    fn set_ip_iflist(s: usize, if_index: u32) -> Result<(), i32> {
        let idx = if_index;
        let rc = unsafe { setsockopt(s, IPPROTO_IP, IP_IFLIST, (&raw const idx).cast::<u8>(), 4) };
        if rc == SOCKET_ERROR {
            Err(unsafe { WSAGetLastError() })
        } else {
            Ok(())
        }
    }

    fn setsockopt_u32(s: usize, level: i32, optname: i32, val: u32) -> Result<(), i32> {
        let rc = unsafe { setsockopt(s, level, optname, (&raw const val).cast::<u8>(), 4) };
        if rc == SOCKET_ERROR {
            Err(unsafe { WSAGetLastError() })
        } else {
            Ok(())
        }
    }

    fn getsockopt_u32(s: usize, level: i32, optname: i32) -> Result<u32, i32> {
        let mut val: u32 = 0;
        let mut len: i32 = 4;
        let rc = unsafe {
            getsockopt(
                s,
                level,
                optname,
                (&raw mut val).cast::<u8>(),
                &raw mut len,
            )
        };
        if rc == SOCKET_ERROR {
            Err(unsafe { WSAGetLastError() })
        } else {
            Ok(val)
        }
    }

    fn getsockopt_u32_list(s: usize, level: i32, optname: i32) -> Result<Vec<u32>, i32> {
        let mut buf = [0_u8; 64];
        let mut len: i32 = buf.len() as i32;
        let rc = unsafe { getsockopt(s, level, optname, buf.as_mut_ptr(), &raw mut len) };
        if rc == SOCKET_ERROR {
            return Err(unsafe { WSAGetLastError() });
        }
        let n = usize::try_from(len).unwrap_or(0).min(buf.len());
        let mut out = Vec::with_capacity(n / 4);
        for ch in buf[..n].chunks_exact(4) {
            out.push(u32::from_ne_bytes([ch[0], ch[1], ch[2], ch[3]]));
        }
        Ok(out)
    }

    fn discover_loopback_index() -> Option<u32> {
        let mut size: u32 = 0;
        let rc = unsafe { GetIfTable(core::ptr::null_mut(), &raw mut size, 1) };
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 256];
        let rc2 = unsafe { GetIfTable(buf.as_mut_ptr(), &raw mut size, 1) };
        if rc2 != 0 || size < 4 {
            return None;
        }
        let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let row_size = core::mem::size_of::<MibIfRow>();
        for i in 0..count {
            let off = 4 + i * row_size;
            if off + row_size > buf.len() {
                break;
            }
            let row = unsafe {
                buf.as_ptr()
                    .add(off)
                    .cast::<MibIfRow>()
                    .read_unaligned()
            };
            if row.dw_type == MIB_IF_TYPE_LOOPBACK {
                return Some(row.dw_index);
            }
        }
        None
    }

    fn sockaddr_v6(ip: Ipv6Addr, port: u16) -> SockAddrIn6 {
        SockAddrIn6 {
            sin6_family: AF_INET6,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: ip.octets(),
            sin6_scope_id: 0,
        }
    }

    fn run_probe_h() -> bool {
        println!("\n=== Probe H: Kernel getsockopt Round-Trip Verification ===");
        let mut all_ok = true;

        // Gather IPv4 test targets: active non-loopback UP iface + loopback iface.
        let ifaces = discover_interfaces();
        let mut v4_targets: Vec<(String, u32, Ipv4Addr)> = Vec::new();
        if let Some(lo_idx) = discover_loopback_index() {
            v4_targets.push(("loopback".to_owned(), lo_idx, Ipv4Addr::LOCALHOST));
        }
        if let Some(up_if) = ifaces
            .iter()
            .find(|i| i.is_up && i.oper_status == IF_OPER_STATUS_OPERATIONAL && i.ip.is_some())
            && let Some(ip) = up_if.ip
        {
            v4_targets.push((format!("up({})", up_if.descr), up_if.index, ip));
        }

        for (label, idx, ip) in &v4_targets {
            println!("\n--- Probe H1 (IPv4 UDP on {label} ifIndex={idx}, ip={ip}) ---");
            let unbound = OwnedSocket(unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) });
            let _ = bind_v4(unbound.0, *ip, 0);
            let unb_uif = getsockopt_u32(unbound.0, IPPROTO_IP, IP_UNICAST_IF);
            let unb_ifl = getsockopt_u32(unbound.0, IPPROTO_IP, IP_IFLIST);
            let unb_list = getsockopt_u32_list(unbound.0, IPPROTO_IP, IP_GET_IFLIST);
            println!(
                "  unbound negative-control: IP_UNICAST_IF={unb_uif:?}, IP_IFLIST={unb_ifl:?}, IP_GET_IFLIST={unb_list:?}"
            );

            let udp = OwnedSocket(unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) });
            let r_uif = set_ip_unicast_if(udp.0, *idx);
            let r_ifl = setsockopt_u32(udp.0, IPPROTO_IP, IP_IFLIST, 1);
            let r_add = setsockopt_u32(udp.0, IPPROTO_IP, IP_ADD_IFLIST, *idx);
            let r_bind = bind_v4(udp.0, *ip, 0);
            // Empirical Windows quirk: setsockopt(IP_UNICAST_IF) takes to_be(), whereas
            // getsockopt(IP_UNICAST_IF) returns the raw u32 in host byte order!
            let g_uif = getsockopt_u32(udp.0, IPPROTO_IP, IP_UNICAST_IF);
            let g_ifl = getsockopt_u32(udp.0, IPPROTO_IP, IP_IFLIST);
            let g_list = getsockopt_u32_list(udp.0, IPPROTO_IP, IP_GET_IFLIST);
            println!(
                "  bound: set=({r_uif:?}, {r_ifl:?}, {r_add:?}) bind={r_bind:?} -> get: IP_UNICAST_IF={g_uif:?}, IP_IFLIST={g_ifl:?}, IP_GET_IFLIST={g_list:?}"
            );
            if g_uif != Ok(*idx) || g_ifl != Ok(1) || g_list.as_deref() != Ok(&[*idx][..]) {
                println!("  [H1 MISMATCH] expected IP_UNICAST_IF={idx}, IP_IFLIST=1, IP_GET_IFLIST=[{idx}]");
                all_ok = false;
            }

            println!("\n--- Probe H2 (IPv4 TCP connect + listen + accept on {label} ifIndex={idx}, ip={ip}) ---");
            let lst = OwnedSocket(unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) });
            let _ = set_ip_unicast_if(lst.0, *idx);
            let bound_lst = bind_v4(lst.0, *ip, 0);
            let r_lst = unsafe { listen(lst.0, 4) };
            let g_lst_uif = getsockopt_u32(lst.0, IPPROTO_IP, IP_UNICAST_IF);
            println!("  listener: bind={bound_lst:?}, listen={r_lst}, getsockopt(IP_UNICAST_IF)={g_lst_uif:?}");
            if g_lst_uif != Ok(*idx) {
                all_ok = false;
            }

            if let Ok((_, lport)) = bound_lst {
                let cli = OwnedSocket(unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) });
                let _ = set_ip_unicast_if(cli.0, *idx);
                let bound_cli = bind_v4(cli.0, *ip, 0);
                let dst = sockaddr_v4(*ip, lport);
                let r_conn = unsafe {
                    connect(
                        cli.0,
                        &raw const dst,
                        core::mem::size_of::<SockAddrIn>() as i32,
                    )
                };
                let g_cli_uif = getsockopt_u32(cli.0, IPPROTO_IP, IP_UNICAST_IF);
                println!("  client: bind={bound_cli:?}, connect={r_conn}, getsockopt(IP_UNICAST_IF)={g_cli_uif:?}");
                if g_cli_uif != Ok(*idx) {
                    all_ok = false;
                }

                let mut from = SockAddrIn::default();
                let mut from_len = core::mem::size_of::<SockAddrIn>() as i32;
                let acc_raw = unsafe { accept(lst.0, &raw mut from, &raw mut from_len) };
                if acc_raw == INVALID_SOCKET {
                    println!("  accept failed: WSA={}", unsafe { WSAGetLastError() });
                    all_ok = false;
                } else {
                    let acc = OwnedSocket(acc_raw);
                    let g_acc_uif = getsockopt_u32(acc.0, IPPROTO_IP, IP_UNICAST_IF);
                    println!("  accepted child (initial): getsockopt(IP_UNICAST_IF)={g_acc_uif:?}");
                    if g_acc_uif != Ok(*idx) {
                        all_ok = false;
                    }
                }
            }
        }

        if let Some(lo_idx) = discover_loopback_index() {
            println!("\n--- Probe H3 (IPv6 UDP + TCP on loopback ::1, ifIndex={lo_idx}) ---");
            let udp6 = OwnedSocket(unsafe { socket(AF_INET6 as i32, SOCK_DGRAM, IPPROTO_UDP) });
            let _ = setsockopt_u32(udp6.0, IPPROTO_IPV6, IPV6_V6ONLY, 1);
            let r_uif6 = setsockopt_u32(udp6.0, IPPROTO_IPV6, IPV6_UNICAST_IF, lo_idx);
            let r_ifl6 = setsockopt_u32(udp6.0, IPPROTO_IPV6, IPV6_IFLIST, 1);
            let r_add6 = setsockopt_u32(udp6.0, IPPROTO_IPV6, IPV6_ADD_IFLIST, lo_idx);
            let sa_u6 = sockaddr_v6(Ipv6Addr::LOCALHOST, 0);
            let r_b6 = unsafe {
                bind(
                    udp6.0,
                    (&raw const sa_u6).cast::<SockAddrIn>(),
                    core::mem::size_of::<SockAddrIn6>() as i32,
                )
            };
            let g_uif6 = getsockopt_u32(udp6.0, IPPROTO_IPV6, IPV6_UNICAST_IF);
            let g_ifl6 = getsockopt_u32(udp6.0, IPPROTO_IPV6, IPV6_IFLIST);
            let g_list6 = getsockopt_u32_list(udp6.0, IPPROTO_IPV6, IPV6_GET_IFLIST);
            println!(
                "  IPv6 UDP: set=({r_uif6:?}, {r_ifl6:?}, {r_add6:?}) bind={r_b6} -> get: IPV6_UNICAST_IF={g_uif6:?}, IPV6_IFLIST={g_ifl6:?}, IPV6_GET_IFLIST={g_list6:?}"
            );
            if g_uif6 != Ok(lo_idx) || g_ifl6 != Ok(1) || g_list6.as_deref() != Ok(&[lo_idx][..]) {
                all_ok = false;
            }

            let lst6 = OwnedSocket(unsafe { socket(AF_INET6 as i32, SOCK_STREAM, IPPROTO_TCP) });
            let _ = setsockopt_u32(lst6.0, IPPROTO_IPV6, IPV6_V6ONLY, 1);
            let _ = setsockopt_u32(lst6.0, IPPROTO_IPV6, IPV6_UNICAST_IF, lo_idx);
            let sa_l6 = sockaddr_v6(Ipv6Addr::LOCALHOST, 0);
            let r_bl6 = unsafe {
                bind(
                    lst6.0,
                    (&raw const sa_l6).cast::<SockAddrIn>(),
                    core::mem::size_of::<SockAddrIn6>() as i32,
                )
            };
            let _ = unsafe { listen(lst6.0, 4) };
            let mut sa_bound6 = SockAddrIn6::default();
            let mut len6 = core::mem::size_of::<SockAddrIn6>() as i32;
            let _ = unsafe {
                getsockname(
                    lst6.0,
                    (&raw mut sa_bound6).cast::<SockAddrIn>(),
                    &raw mut len6,
                )
            };
            let g_lst6_uif = getsockopt_u32(lst6.0, IPPROTO_IPV6, IPV6_UNICAST_IF);
            println!(
                "  IPv6 TCP listener: bind={r_bl6} port={} getsockopt(IPV6_UNICAST_IF)={g_lst6_uif:?}",
                u16::from_be(sa_bound6.sin6_port)
            );
            if g_lst6_uif != Ok(lo_idx) {
                all_ok = false;
            }

            let cli6 = OwnedSocket(unsafe { socket(AF_INET6 as i32, SOCK_STREAM, IPPROTO_TCP) });
            let _ = setsockopt_u32(cli6.0, IPPROTO_IPV6, IPV6_V6ONLY, 1);
            let _ = setsockopt_u32(cli6.0, IPPROTO_IPV6, IPV6_UNICAST_IF, lo_idx);
            let sa_c6 = sockaddr_v6(Ipv6Addr::LOCALHOST, 0);
            let _ = unsafe {
                bind(
                    cli6.0,
                    (&raw const sa_c6).cast::<SockAddrIn>(),
                    core::mem::size_of::<SockAddrIn6>() as i32,
                )
            };
            let dst6 = sockaddr_v6(Ipv6Addr::LOCALHOST, u16::from_be(sa_bound6.sin6_port));
            let r_conn6 = unsafe {
                connect(
                    cli6.0,
                    (&raw const dst6).cast::<SockAddrIn>(),
                    core::mem::size_of::<SockAddrIn6>() as i32,
                )
            };
            let g_cli6_uif = getsockopt_u32(cli6.0, IPPROTO_IPV6, IPV6_UNICAST_IF);
            println!("  IPv6 TCP client: connect={r_conn6} getsockopt(IPV6_UNICAST_IF)={g_cli6_uif:?}");
            if g_cli6_uif != Ok(lo_idx) {
                all_ok = false;
            }

            let mut from6 = SockAddrIn6::default();
            let mut from6_len = core::mem::size_of::<SockAddrIn6>() as i32;
            let acc6_raw = unsafe {
                accept(
                    lst6.0,
                    (&raw mut from6).cast::<SockAddrIn>(),
                    &raw mut from6_len,
                )
            };
            if acc6_raw == INVALID_SOCKET {
                println!("  IPv6 accept failed: WSA={}", unsafe { WSAGetLastError() });
                all_ok = false;
            } else {
                let acc6 = OwnedSocket(acc6_raw);
                let g_acc6_uif = getsockopt_u32(acc6.0, IPPROTO_IPV6, IPV6_UNICAST_IF);
                println!("  IPv6 accepted child (initial): getsockopt(IPV6_UNICAST_IF)={g_acc6_uif:?}");
                if g_acc6_uif != Ok(lo_idx) {
                    let r_rebind6 = setsockopt_u32(acc6.0, IPPROTO_IPV6, IPV6_UNICAST_IF, lo_idx);
                    let g_acc6_after = getsockopt_u32(acc6.0, IPPROTO_IPV6, IPV6_UNICAST_IF);
                    println!(
                        "  IPv6 accepted child (post-accept setsockopt): set={r_rebind6:?}, getsockopt(IPV6_UNICAST_IF)={g_acc6_after:?}"
                    );
                    if g_acc6_after != Ok(lo_idx) {
                        all_ok = false;
                    }
                }
            }
        }
        println!("=== Probe H result: all_ok={all_ok} ===");
        all_ok
    }

    fn bind_v4(s: usize, ip: Ipv4Addr, port: u16) -> Result<(Ipv4Addr, u16), i32> {
        let sa = sockaddr_v4(ip, port);
        let rc = unsafe { bind(s, &raw const sa, core::mem::size_of::<SockAddrIn>() as i32) };
        if rc == SOCKET_ERROR {
            return Err(unsafe { WSAGetLastError() });
        }
        getsockname_v4(s)
    }

    fn discover_ip_map() -> std::collections::BTreeMap<u32, Ipv4Addr> {
        let mut map = std::collections::BTreeMap::new();
        let mut size: u32 = 0;
        let rc = unsafe { GetIpAddrTable(core::ptr::null_mut(), &raw mut size, 1) };
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return map;
        }
        let mut buf = vec![0u8; size as usize + 64];
        let rc2 = unsafe { GetIpAddrTable(buf.as_mut_ptr(), &raw mut size, 1) };
        if rc2 != 0 || size < 4 {
            return map;
        }
        let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let row_size = core::mem::size_of::<MibIpAddrRow>();
        for i in 0..count {
            let off = 4 + i * row_size;
            if off + row_size > buf.len() {
                break;
            }
            let row = unsafe {
                buf.as_ptr()
                    .add(off)
                    .cast::<MibIpAddrRow>()
                    .read_unaligned()
            };
            let ip = Ipv4Addr::from(row.dw_addr.to_ne_bytes());
            if !ip.is_loopback() && !ip.is_unspecified() {
                map.entry(row.dw_index).or_insert(ip);
            }
        }
        map
    }

    fn discover_interfaces() -> Vec<DiscoveredIface> {
        let ip_map = discover_ip_map();
        let mut size: u32 = 0;
        let rc = unsafe { GetIfTable(core::ptr::null_mut(), &raw mut size, 1) };
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; size as usize + 256];
        let rc2 = unsafe { GetIfTable(buf.as_mut_ptr(), &raw mut size, 1) };
        if rc2 != 0 || size < 4 {
            return Vec::new();
        }
        let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let row_size = core::mem::size_of::<MibIfRow>();
        let mut out = Vec::new();
        for i in 0..count {
            let off = 4 + i * row_size;
            if off + row_size > buf.len() {
                break;
            }
            let row = unsafe { buf.as_ptr().add(off).cast::<MibIfRow>().read_unaligned() };
            if row.dw_type == MIB_IF_TYPE_LOOPBACK {
                continue;
            }
            let dlen = (row.dw_descr_len as usize).min(256);
            let descr = String::from_utf8_lossy(&row.b_descr[..dlen])
                .trim_end_matches('\0')
                .to_owned();
            out.push(DiscoveredIface {
                index: row.dw_index,
                ip: ip_map.get(&row.dw_index).copied(),
                oper_status: row.dw_oper_status,
                is_up: row.dw_oper_status == IF_OPER_STATUS_OPERATIONAL,
                descr,
            });
        }
        out
    }

    fn best_route_if(dest: Ipv4Addr) -> Option<u32> {
        let mut row = MibIpForwardRow::default();
        let rc = unsafe { GetBestRoute(u32::from_ne_bytes(dest.octets()), 0, &raw mut row) };
        if rc == 0 {
            Some(row.dw_forward_if_index)
        } else {
            None
        }
    }

    fn make_udp_listener(bind_ip: Ipv4Addr) -> Result<(OwnedSocket, u16), i32> {
        let s = unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) };
        if s == INVALID_SOCKET {
            return Err(unsafe { WSAGetLastError() });
        }
        let sock = OwnedSocket(s);
        let timeout_ms: u32 = 150;
        unsafe {
            let _ = setsockopt(
                sock.0,
                SOL_SOCKET,
                SO_RCVTIMEO,
                (&raw const timeout_ms).cast::<u8>(),
                4,
            );
        }
        let (_, port) = bind_v4(sock.0, bind_ip, 0)?;
        Ok((sock, port))
    }

    fn make_tcp_listener(bind_ip: Ipv4Addr) -> Result<(OwnedSocket, u16), i32> {
        let s = unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) };
        if s == INVALID_SOCKET {
            return Err(unsafe { WSAGetLastError() });
        }
        let sock = OwnedSocket(s);
        let (_, port) = bind_v4(sock.0, bind_ip, 0)?;
        if unsafe { listen(sock.0, 4) } == SOCKET_ERROR {
            return Err(unsafe { WSAGetLastError() });
        }
        let mut nonblocking: u32 = 1;
        unsafe {
            let _ = ioctlsocket(sock.0, FIONBIO, &raw mut nonblocking);
        }
        Ok((sock, port))
    }

    fn try_recv_udp(listener: usize) -> Option<(Vec<u8>, Ipv4Addr, u16)> {
        let mut buf = [0u8; 256];
        let mut from = SockAddrIn::default();
        let mut from_len = core::mem::size_of::<SockAddrIn>() as i32;
        let n = unsafe {
            recvfrom(
                listener,
                buf.as_mut_ptr(),
                buf.len() as i32,
                0,
                &raw mut from,
                &raw mut from_len,
            )
        };
        if n > 0 {
            let (ip, port) = ip_from_sockaddr(&from);
            Some((buf[..n as usize].to_vec(), ip, port))
        } else {
            None
        }
    }

    fn try_accept_tcp(listener: usize, wait_ms: i32) -> Option<(Ipv4Addr, u16)> {
        let mut rfds = FdSet {
            fd_count: 1,
            fd_array: [0; 64],
        };
        rfds.fd_array[0] = listener;
        let tv = TimeVal {
            tv_sec: wait_ms / 1000,
            tv_usec: (wait_ms % 1000) * 1000,
        };
        let ready = unsafe {
            select(
                0,
                &raw mut rfds,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw const tv,
            )
        };
        if ready <= 0 {
            return None;
        }
        let mut from = SockAddrIn::default();
        let mut len = core::mem::size_of::<SockAddrIn>() as i32;
        let accepted = unsafe { accept(listener, &raw mut from, &raw mut len) };
        if accepted == INVALID_SOCKET {
            None
        } else {
            let _acc = OwnedSocket(accepted);
            Some(ip_from_sockaddr(&from))
        }
    }

    #[derive(Default)]
    struct VerdictTracker {
        fail_open_events: Vec<String>,
    }

    impl VerdictTracker {
        fn record_leak(&mut self, msg: impl Into<String>) {
            let m = msg.into();
            println!("  [FAIL-OPEN EVIDENCE] {m}");
            self.fail_open_events.push(m);
        }
    }

    struct ProbeSpec<'a> {
        label: &'a str,
        if_index: u32,
        bind_ip: Option<Ipv4Addr>,
        target_ip: Ipv4Addr,
        target_port: u16,
        listener_opt: Option<usize>,
        expect_blocked: bool,
    }

    fn run_udp_probe(spec: &ProbeSpec<'_>, tracker: &mut VerdictTracker) {
        let ProbeSpec {
            label,
            if_index,
            bind_ip,
            target_ip,
            target_port,
            listener_opt,
            expect_blocked,
        } = *spec;
        println!("\n--- {label} ---");
        println!(
            "  config: IP_UNICAST_IF={if_index}, bind_ip={bind_ip:?}, target={target_ip}:{target_port}, expect_blocked={expect_blocked}"
        );
        let s = unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) };
        if s == INVALID_SOCKET {
            println!("  socket() failed: WSA={}", unsafe { WSAGetLastError() });
            return;
        }
        let sock = OwnedSocket(s);

        let opt_res = set_ip_unicast_if(sock.0, if_index);
        println!("  setsockopt(IP_UNICAST_IF={if_index}) -> {opt_res:?}");

        let bind_res = match bind_ip {
            Some(ip) => bind_v4(sock.0, ip, 0),
            None => bind_v4(sock.0, Ipv4Addr::UNSPECIFIED, 0),
        };
        println!("  bind() -> {bind_res:?}");
        if bind_res.is_err() {
            println!("  blocked at bind() (fail-closed)");
            return;
        }

        let dest = sockaddr_v4(target_ip, target_port);
        let payload = label.as_bytes();
        let sent = unsafe {
            sendto(
                sock.0,
                payload.as_ptr(),
                payload.len() as i32,
                0,
                &raw const dest,
                core::mem::size_of::<SockAddrIn>() as i32,
            )
        };
        let wsa = if sent == SOCKET_ERROR {
            unsafe { WSAGetLastError() }
        } else {
            0
        };
        let local_after = getsockname_v4(sock.0);
        println!("  sendto() -> rc={sent}, WSA={wsa}, getsockname_after={local_after:?}");

        if let Some(lst) = listener_opt {
            let received = try_recv_udp(lst);
            println!(
                "  listener recvfrom() -> {:?}",
                received.as_ref().map(|(b, ip, p)| (b.len(), ip, p))
            );
            if expect_blocked && received.is_some() {
                tracker.record_leak(format!(
                    "{label}: packet arrived on UP listener despite IP_UNICAST_IF={if_index}, bind={bind_ip:?} (setsockopt={opt_res:?}, local_after={local_after:?})"
                ));
            }
        } else if expect_blocked && sent >= 0 {
            tracker.record_leak(format!(
                "{label}: sendto({target_ip}:{target_port}) succeeded (rc={sent}) despite IP_UNICAST_IF={if_index}, bind={bind_ip:?} (setsockopt={opt_res:?}, local_after={local_after:?})"
            ));
        }
    }

    fn run_tcp_probe(spec: &ProbeSpec<'_>, tracker: &mut VerdictTracker) {
        let ProbeSpec {
            label,
            if_index,
            bind_ip,
            target_ip,
            target_port,
            listener_opt,
            expect_blocked,
        } = *spec;
        println!("\n--- {label} ---");
        println!(
            "  config: IP_UNICAST_IF={if_index}, bind_ip={bind_ip:?}, target={target_ip}:{target_port}, expect_blocked={expect_blocked}"
        );
        let s = unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) };
        if s == INVALID_SOCKET {
            println!("  socket() failed: WSA={}", unsafe { WSAGetLastError() });
            return;
        }
        let sock = OwnedSocket(s);

        let opt_res = set_ip_unicast_if(sock.0, if_index);
        println!("  setsockopt(IP_UNICAST_IF={if_index}) -> {opt_res:?}");

        let bind_res = match bind_ip {
            Some(ip) => bind_v4(sock.0, ip, 0),
            None => bind_v4(sock.0, Ipv4Addr::UNSPECIFIED, 0),
        };
        println!("  bind() -> {bind_res:?}");
        if bind_res.is_err() {
            println!("  blocked at bind() (fail-closed)");
            return;
        }

        let mut nonblocking: u32 = 1;
        unsafe {
            let _ = ioctlsocket(sock.0, FIONBIO, &raw mut nonblocking);
        }
        let dest = sockaddr_v4(target_ip, target_port);
        let rc = unsafe {
            connect(
                sock.0,
                &raw const dest,
                core::mem::size_of::<SockAddrIn>() as i32,
            )
        };
        let wsa = if rc == SOCKET_ERROR {
            unsafe { WSAGetLastError() }
        } else {
            0
        };
        let mut connected = rc == 0;
        let mut select_detail = None;
        if rc == SOCKET_ERROR && wsa == 10035 {
            let mut wfds = FdSet {
                fd_count: 1,
                fd_array: [0; 64],
            };
            wfds.fd_array[0] = sock.0;
            let mut efds = wfds;
            let tv = TimeVal {
                tv_sec: 0,
                tv_usec: 250_000,
            };
            let sel = unsafe {
                select(
                    0,
                    core::ptr::null_mut(),
                    &raw mut wfds,
                    &raw mut efds,
                    &raw const tv,
                )
            };
            let so_err = get_so_error(sock.0);
            if sel > 0 && wfds.fd_count > 0 && so_err == 0 {
                connected = true;
            } else {
                select_detail = Some(format!(
                    "select={sel}, wfds={}, efds={}, SO_ERROR={so_err}",
                    wfds.fd_count, efds.fd_count
                ));
            }
        }
        let local_after = getsockname_v4(sock.0);
        println!(
            "  connect() -> rc={rc}, WSA={wsa}, connected={connected}, detail={select_detail:?}, getsockname_after={local_after:?}"
        );

        if let Some(lst) = listener_opt {
            let accepted = try_accept_tcp(lst, 150);
            println!("  listener accept() -> {accepted:?}");
            if expect_blocked && (connected || accepted.is_some()) {
                tracker.record_leak(format!(
                    "{label}: TCP connect succeeded (accepted={accepted:?}) on UP listener despite IP_UNICAST_IF={if_index}, bind={bind_ip:?} (setsockopt={opt_res:?}, local_after={local_after:?})"
                ));
            }
        } else if expect_blocked && connected {
            tracker.record_leak(format!(
                "{label}: TCP connect to {target_ip}:{target_port} succeeded despite IP_UNICAST_IF={if_index}, bind={bind_ip:?}"
            ));
        }
    }

    fn run_live_drop_loop(adapter_name: &str) -> i32 {
        let mut c_name = adapter_name.as_bytes().to_vec();
        c_name.push(0);
        let idx = unsafe { if_nametoindex(c_name.as_ptr()) };
        if idx == 0 {
            eprintln!("if_nametoindex({adapter_name}) returned 0");
            return 2;
        }
        let ifaces = discover_interfaces();
        let Some(target_iface) = ifaces.iter().find(|i| i.index == idx) else {
            eprintln!("interface {adapter_name} (ifIndex={idx}) not found in GetIfTable");
            return 2;
        };
        let Some(target_ip) = target_iface.ip else {
            eprintln!("no active IPv4 found on {adapter_name} (ifIndex={idx})");
            return 2;
        };
        let alt_iface = ifaces
            .iter()
            .find(|i| i.index != idx && i.is_up && i.ip.is_some());
        println!(
            "Live-drop target: ifIndex={} ip={} descr='{}'",
            target_iface.index, target_ip, target_iface.descr
        );
        if let Some(alt) = alt_iface {
            println!(
                "Alternate UP interface: ifIndex={} ip={:?} descr='{}'",
                alt.index, alt.ip, alt.descr
            );
        }

        let s1 = OwnedSocket(unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) });
        let s2 = OwnedSocket(unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) });
        let s3 = OwnedSocket(unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) });
        let _ = set_ip_unicast_if(s1.0, idx);
        let _ = bind_v4(s1.0, Ipv4Addr::UNSPECIFIED, 0);

        let _ = set_ip_unicast_if(s2.0, idx);
        let _ = bind_v4(s2.0, target_ip, 0);

        let _ = set_ip_unicast_if(s3.0, idx);
        let iflist_res = set_ip_iflist(s3.0, idx);
        let _ = bind_v4(s3.0, target_ip, 0);
        println!("IP_IFLIST setsockopt result: {iflist_res:?}");

        let alt_listener = alt_iface.and_then(|a| a.ip.and_then(|ip| make_udp_listener(ip).ok()));
        println!("READY");
        let _ = io::stdout().flush();

        let ext_dest = sockaddr_v4(Ipv4Addr::new(198, 51, 100, 1), 9999);
        let mut leaked = false;

        for tick in 0..40_u32 {
            std::thread::sleep(Duration::from_millis(250));
            let cur_up = discover_interfaces()
                .into_iter()
                .any(|i| i.index == idx && i.is_up);
            for (name, sock) in [
                ("unicast_if_only", s1.0),
                ("unicast_if+src_bind", s2.0),
                ("unicast_if+iflist+src_bind", s3.0),
            ] {
                let msg = format!("tick={tick} {name}");
                let rc = unsafe {
                    sendto(
                        sock,
                        msg.as_ptr(),
                        msg.len() as i32,
                        0,
                        &raw const ext_dest,
                        core::mem::size_of::<SockAddrIn>() as i32,
                    )
                };
                let wsa = if rc == SOCKET_ERROR {
                    unsafe { WSAGetLastError() }
                } else {
                    0
                };
                let local = getsockname_v4(sock);
                println!(
                    "[tick={tick:02} iface_up={cur_up}] {name}: sendto(198.51.100.1) rc={rc} WSA={wsa} local={local:?}"
                );
                if !cur_up && rc >= 0 {
                    println!(
                        "  [FAIL-OPEN] {name} sent {rc} bytes while target interface was DOWN!"
                    );
                    leaked = true;
                }
                if let Some((ref lst, lst_port)) = alt_listener
                    && let Some(alt_ip) = alt_iface.and_then(|a| a.ip)
                {
                    let alt_dest = sockaddr_v4(alt_ip, lst_port);
                    let rc_alt = unsafe {
                        sendto(
                            sock,
                            msg.as_ptr(),
                            msg.len() as i32,
                            0,
                            &raw const alt_dest,
                            core::mem::size_of::<SockAddrIn>() as i32,
                        )
                    };
                    if let Some((got, from_ip, _)) = try_recv_udp(lst.0) {
                        println!(
                            "  [FAIL-OPEN] {name} delivered {} bytes to alternate interface {alt_ip} from {from_ip} (iface_up={cur_up}, rc_alt={rc_alt})",
                            got.len(),
                        );
                        leaked = true;
                    }
                }
            }
        }

        if leaked {
            println!("LIVE_DROP_VERDICT: FAIL-OPEN");
            1
        } else {
            println!("LIVE_DROP_VERDICT: PASS");
            0
        }
    }

    pub(super) fn run_probe_h_standalone() -> bool {
        let mut wsa = WsaData {
            w_version: 0,
            w_high_version: 0,
            i_max_sockets: 0,
            i_max_udp_dg: 0,
            lp_vendor_info: core::ptr::null_mut(),
            sz_description: [0; 257],
            sz_system_status: [0; 129],
        };
        let rc = unsafe { WSAStartup(0x0202, &raw mut wsa) };
        if rc != 0 {
            return false;
        }
        let ok = run_probe_h();
        unsafe {
            let _ = WSACleanup();
        }
        ok
    }

    pub fn run() -> i32 {
        let mut wsa = WsaData {
            w_version: 0,
            w_high_version: 0,
            i_max_sockets: 0,
            i_max_udp_dg: 0,
            lp_vendor_info: core::ptr::null_mut(),
            sz_description: [0; 257],
            sz_system_status: [0; 129],
        };
        let startup_rc = unsafe { WSAStartup(0x0202, &raw mut wsa) };
        if startup_rc != 0 {
            eprintln!("WSAStartup failed: {startup_rc}");
            return 2;
        }

        let args: Vec<String> = std::env::args().collect();
        if let Some(pos) = args.iter().position(|a| a == "--live-drop-adapter") {
            let Some(name) = args.get(pos + 1) else {
                eprintln!("--live-drop-adapter requires an adapter name");
                unsafe { WSACleanup() };
                return 2;
            };
            let rc = run_live_drop_loop(name);
            unsafe { WSACleanup() };
            return rc;
        }

        println!("=== Windows IP_UNICAST_IF Empirical Live-Drop Probe ===");
        let ifaces = discover_interfaces();
        for iface in &ifaces {
            if iface.is_up
                || iface.ip.is_some()
                || iface.descr.contains("Bluetooth")
                || iface.descr.contains("Wi-Fi")
                || iface.descr.contains("Ethernet")
            {
                println!(
                    "  ifIndex={:<3} up={:<5} oper={:<2} ip={:<17} descr={}",
                    iface.index,
                    iface.is_up,
                    iface.oper_status,
                    iface
                        .ip
                        .map_or_else(|| "None".to_owned(), |x| x.to_string()),
                    iface.descr
                );
            }
        }

        let default_route_if = best_route_if(Ipv4Addr::new(198, 51, 100, 1));
        println!("  GetBestRoute(198.51.100.1) -> ifIndex={default_route_if:?}");

        let up_iface = default_route_if
            .and_then(|idx| {
                ifaces
                    .iter()
                    .find(|i| i.index == idx && i.is_up && i.ip.is_some())
            })
            .or_else(|| ifaces.iter().find(|i| i.is_up && i.ip.is_some()))
            .cloned();
        let alt_up_iface = up_iface.as_ref().and_then(|u| {
            ifaces
                .iter()
                .find(|i| i.is_up && i.ip.is_some() && i.index != u.index)
                .cloned()
        });
        let down_iface = ifaces
            .iter()
            .find(|i| !i.is_up && i.ip.is_some())
            .or_else(|| {
                ifaces.iter().find(|i| {
                    !i.is_up && !i.descr.contains("Filter") && !i.descr.contains("Scheduler")
                })
            })
            .or_else(|| ifaces.iter().find(|i| !i.is_up))
            .cloned();
        let missing_if_index = 99_999_u32;

        let Some(up) = up_iface else {
            eprintln!("No UP non-loopback IPv4 interface discovered.");
            unsafe { WSACleanup() };
            return 2;
        };
        let up_ip = up.ip.expect("UP iface has IPv4");

        let (udp_lst, udp_port) = make_udp_listener(up_ip).expect("UDP listener on UP iface");
        let (tcp_lst, tcp_port) = make_tcp_listener(up_ip).expect("TCP listener on UP iface");
        println!(
            "  UP listener bound on {}:{} (UDP) and {}:{} (TCP) [ifIndex={}]",
            up_ip, udp_port, up_ip, tcp_port, up.index
        );

        let ext_ip = Ipv4Addr::new(198, 51, 100, 1);
        let ext_port = 9999_u16;
        let mut tracker = VerdictTracker::default();

        // Probe A & B & D1/D2: DOWN / Disconnected interface
        if let Some(ref down) = down_iface {
            run_udp_probe(
                &ProbeSpec {
                    label: "Probe A1: UDP IP_UNICAST_IF=<DOWN> + bind(0.0.0.0) -> UP listener",
                    if_index: down.index,
                    bind_ip: None,
                    target_ip: up_ip,
                    target_port: udp_port,
                    listener_opt: Some(udp_lst.0),
                    expect_blocked: true,
                },
                &mut tracker,
            );
            run_udp_probe(
                &ProbeSpec {
                    label: "Probe A2: UDP IP_UNICAST_IF=<DOWN> + bind(0.0.0.0) -> 198.51.100.1",
                    if_index: down.index,
                    bind_ip: None,
                    target_ip: ext_ip,
                    target_port: ext_port,
                    listener_opt: None,
                    expect_blocked: true,
                },
                &mut tracker,
            );
            if let Some(down_ip) = down.ip {
                run_udp_probe(
                    &ProbeSpec {
                        label: "Probe B1: UDP IP_UNICAST_IF=<DOWN> + bind(<DOWN IP>) -> UP listener",
                        if_index: down.index,
                        bind_ip: Some(down_ip),
                        target_ip: up_ip,
                        target_port: udp_port,
                        listener_opt: Some(udp_lst.0),
                        expect_blocked: true,
                    },
                    &mut tracker,
                );
                run_udp_probe(
                    &ProbeSpec {
                        label: "Probe B2: UDP IP_UNICAST_IF=<DOWN> + bind(<DOWN IP>) -> 198.51.100.1",
                        if_index: down.index,
                        bind_ip: Some(down_ip),
                        target_ip: ext_ip,
                        target_port: ext_port,
                        listener_opt: None,
                        expect_blocked: true,
                    },
                    &mut tracker,
                );
            }
            run_tcp_probe(
                &ProbeSpec {
                    label: "Probe D1: TCP IP_UNICAST_IF=<DOWN> + bind(0.0.0.0) -> UP listener",
                    if_index: down.index,
                    bind_ip: None,
                    target_ip: up_ip,
                    target_port: tcp_port,
                    listener_opt: Some(tcp_lst.0),
                    expect_blocked: true,
                },
                &mut tracker,
            );
            if let Some(down_ip) = down.ip {
                run_tcp_probe(
                    &ProbeSpec {
                        label: "Probe D2: TCP IP_UNICAST_IF=<DOWN> + bind(<DOWN IP>) -> UP listener",
                        if_index: down.index,
                        bind_ip: Some(down_ip),
                        target_ip: up_ip,
                        target_port: tcp_port,
                        listener_opt: Some(tcp_lst.0),
                        expect_blocked: true,
                    },
                    &mut tracker,
                );
            }
        } else {
            println!("\n[NOTE] No Disconnected/Down interface present; skipping Probes A/B/D1/D2.");
        }

        // Probe C & D3/D4: Non-existent / disappeared interface index
        run_udp_probe(
            &ProbeSpec {
                label: "Probe C1: UDP IP_UNICAST_IF=<MISSING 99999> + bind(0.0.0.0) -> UP listener",
                if_index: missing_if_index,
                bind_ip: None,
                target_ip: up_ip,
                target_port: udp_port,
                listener_opt: Some(udp_lst.0),
                expect_blocked: true,
            },
            &mut tracker,
        );
        run_udp_probe(
            &ProbeSpec {
                label: "Probe C2: UDP IP_UNICAST_IF=<MISSING 99999> + bind(<UP IP>) -> UP listener",
                if_index: missing_if_index,
                bind_ip: Some(up_ip),
                target_ip: up_ip,
                target_port: udp_port,
                listener_opt: Some(udp_lst.0),
                expect_blocked: true,
            },
            &mut tracker,
        );
        run_udp_probe(
            &ProbeSpec {
                label: "Probe C3: UDP IP_UNICAST_IF=<MISSING 99999> + bind(0.0.0.0) -> 198.51.100.1",
                if_index: missing_if_index,
                bind_ip: None,
                target_ip: ext_ip,
                target_port: ext_port,
                listener_opt: None,
                expect_blocked: true,
            },
            &mut tracker,
        );
        run_tcp_probe(
            &ProbeSpec {
                label: "Probe D3: TCP IP_UNICAST_IF=<MISSING 99999> + bind(0.0.0.0) -> UP listener",
                if_index: missing_if_index,
                bind_ip: None,
                target_ip: up_ip,
                target_port: tcp_port,
                listener_opt: Some(tcp_lst.0),
                expect_blocked: true,
            },
            &mut tracker,
        );
        run_tcp_probe(
            &ProbeSpec {
                label: "Probe D4: TCP IP_UNICAST_IF=<MISSING 99999> + bind(<UP IP>) -> UP listener",
                if_index: missing_if_index,
                bind_ip: Some(up_ip),
                target_ip: up_ip,
                target_port: tcp_port,
                listener_opt: Some(tcp_lst.0),
                expect_blocked: true,
            },
            &mut tracker,
        );

        // Probe E: Cross-interface routing on second UP interface without default route
        if let Some(ref alt) = alt_up_iface
            && let Some(alt_ip) = alt.ip
        {
            run_udp_probe(
                &ProbeSpec {
                    label: "Probe E1: UDP IP_UNICAST_IF=<ALT_UP> + bind(0.0.0.0) -> UP listener (cross-iface)",
                    if_index: alt.index,
                    bind_ip: None,
                    target_ip: up_ip,
                    target_port: udp_port,
                    listener_opt: Some(udp_lst.0),
                    expect_blocked: true,
                },
                &mut tracker,
            );
            run_udp_probe(
                &ProbeSpec {
                    label: "Probe E2: UDP IP_UNICAST_IF=<ALT_UP> + bind(<ALT_UP IP>) -> UP listener (cross-iface)",
                    if_index: alt.index,
                    bind_ip: Some(alt_ip),
                    target_ip: up_ip,
                    target_port: udp_port,
                    listener_opt: Some(udp_lst.0),
                    expect_blocked: true,
                },
                &mut tracker,
            );
            run_udp_probe(
                &ProbeSpec {
                    label: "Probe E3: UDP IP_UNICAST_IF=<ALT_UP> + bind(<ALT_UP IP>) -> 198.51.100.1 (no route on alt)",
                    if_index: alt.index,
                    bind_ip: Some(alt_ip),
                    target_ip: ext_ip,
                    target_port: ext_port,
                    listener_opt: None,
                    expect_blocked: true,
                },
                &mut tracker,
            );
            run_tcp_probe(
                &ProbeSpec {
                    label: "Probe E4: TCP IP_UNICAST_IF=<ALT_UP> + bind(0.0.0.0) -> UP listener (cross-iface)",
                    if_index: alt.index,
                    bind_ip: None,
                    target_ip: up_ip,
                    target_port: tcp_port,
                    listener_opt: Some(tcp_lst.0),
                    expect_blocked: true,
                },
                &mut tracker,
            );
            run_tcp_probe(
                &ProbeSpec {
                    label: "Probe E5: TCP IP_UNICAST_IF=<ALT_UP> + bind(<ALT_UP IP>) -> UP listener (cross-iface)",
                    if_index: alt.index,
                    bind_ip: Some(alt_ip),
                    target_ip: up_ip,
                    target_port: tcp_port,
                    listener_opt: Some(tcp_lst.0),
                    expect_blocked: true,
                },
                &mut tracker,
            );

            // Probe G: Receive-side behavior with IP_UNICAST_IF=<ALT_UP> + bind(0.0.0.0)
            println!(
                "\n--- Probe G1: UDP IP_UNICAST_IF=<ALT_UP> + bind(0.0.0.0) receiving from <UP> ---"
            );
            let rx_sock = OwnedSocket(unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) });
            let timeout_ms: u32 = 150;
            unsafe {
                let _ = setsockopt(
                    rx_sock.0,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    (&raw const timeout_ms).cast::<u8>(),
                    4,
                );
            }
            let opt_rx = set_ip_unicast_if(rx_sock.0, alt.index);
            let bind_rx = bind_v4(rx_sock.0, Ipv4Addr::UNSPECIFIED, 0);
            println!(
                "  setsockopt(IP_UNICAST_IF={}) -> {opt_rx:?}, bind(0.0.0.0) -> {bind_rx:?}",
                alt.index
            );
            if let Ok((_, rx_port)) = bind_rx {
                let tx_sock =
                    OwnedSocket(unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) });
                let _ = set_ip_unicast_if(tx_sock.0, up.index);
                let _ = bind_v4(tx_sock.0, up_ip, 0);
                let dst = sockaddr_v4(up_ip, rx_port);
                let msg = b"probe-g1-rx";
                let _ = unsafe {
                    sendto(
                        tx_sock.0,
                        msg.as_ptr(),
                        msg.len() as i32,
                        0,
                        &raw const dst,
                        core::mem::size_of::<SockAddrIn>() as i32,
                    )
                };
                let got = try_recv_udp(rx_sock.0);
                println!(
                    "  recvfrom() on ALT_UP-bound 0.0.0.0 socket -> {:?}",
                    got.as_ref().map(|(b, ip, p)| (b.len(), ip, p))
                );
                if got.is_some() {
                    tracker.record_leak(format!(
                        "Probe G1: UDP socket with IP_UNICAST_IF={} + bind(0.0.0.0) accepted inbound traffic via UP interface {up_ip} (receive-side not filtered by IP_UNICAST_IF)",
                        alt.index
                    ));
                }
            }

            println!(
                "\n--- Probe G2: UDP IP_UNICAST_IF=<ALT_UP> + IP_IFLIST=<ALT_UP> + bind(0.0.0.0) receiving from <UP> ---"
            );
            let rx_sock2 = OwnedSocket(unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) });
            unsafe {
                let _ = setsockopt(
                    rx_sock2.0,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    (&raw const timeout_ms).cast::<u8>(),
                    4,
                );
            }
            let opt_rx2 = set_ip_unicast_if(rx_sock2.0, alt.index);
            let ifl_rx2 = set_ip_iflist(rx_sock2.0, alt.index);
            let bind_rx2 = bind_v4(rx_sock2.0, Ipv4Addr::UNSPECIFIED, 0);
            println!(
                "  setsockopt(IP_UNICAST_IF={}) -> {opt_rx2:?}, setsockopt(IP_IFLIST={}) -> {ifl_rx2:?}, bind(0.0.0.0) -> {bind_rx2:?}",
                alt.index, alt.index
            );
            if let Ok((_, rx_port2)) = bind_rx2 {
                let tx_sock2 =
                    OwnedSocket(unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) });
                let _ = set_ip_unicast_if(tx_sock2.0, up.index);
                let _ = bind_v4(tx_sock2.0, up_ip, 0);
                let dst2 = sockaddr_v4(up_ip, rx_port2);
                let msg2 = b"probe-g2-rx";
                let _ = unsafe {
                    sendto(
                        tx_sock2.0,
                        msg2.as_ptr(),
                        msg2.len() as i32,
                        0,
                        &raw const dst2,
                        core::mem::size_of::<SockAddrIn>() as i32,
                    )
                };
                let got2 = try_recv_udp(rx_sock2.0);
                println!(
                    "  recvfrom() with IP_IFLIST -> {:?}",
                    got2.as_ref().map(|(b, ip, p)| (b.len(), ip, p))
                );
            }
        }

        let probe_h_ok = run_probe_h();
        if !probe_h_ok {
            tracker.record_leak(
                "Probe H: getsockopt(IP_UNICAST_IF/IPV6_UNICAST_IF/IP_GET_IFLIST) round-trip mismatch"
                    .to_owned(),
            );
        }

        println!("\n=== EMPIRICAL VERDICT ===");
        if tracker.fail_open_events.is_empty() {
            println!("VERDICT: PASS (fails closed on all tested probes)");
        } else {
            println!(
                "VERDICT: FAIL-OPEN ({} fail-open behaviors observed):",
                tracker.fail_open_events.len()
            );
            for (i, ev) in tracker.fail_open_events.iter().enumerate() {
                println!("  {}. {ev}", i + 1);
            }
        }

        unsafe { WSACleanup() };
        0
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn windows_live_drop_smoke_runs_without_panic() {
        #[cfg(windows)]
        {
            let code = super::win::run();
            assert_eq!(code, 0);
        }
    }

    #[test]
    fn probe_h_getsockopt_roundtrips_cleanly() {
        #[cfg(windows)]
        {
            assert!(
                super::win::run_probe_h_standalone(),
                "Probe H getsockopt round-trip must pass"
            );
        }
    }
}
