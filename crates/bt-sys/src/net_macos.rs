//! macOS `getifaddrs`, `IP_BOUND_IF`/`IPV6_BOUND_IF`, and `SCDynamicStore`
//! watcher covering BOTH IPv4 and IPv6 keys (`State:/Network/Interface/.*/IPv4`
//! and `State:/Network/Interface/.*/IPv6`).

use core::ffi::{CStr, c_void};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};

use crate::InterfaceIndex;
use crate::bsd_route::{RT_MSGHDR_SIZE, parse_bsd_route_messages};
use crate::net::{
    InterfaceEventKind, OsInterfaceEvent, OsInterfaceInfo, SocketFamily, diff_interface_snapshots,
    parse_resolv_conf_dns, strip_kame_ipv6_scope_id, validate_interface_info,
    validate_interface_name,
};

const _: () = assert!(core::mem::size_of::<libc::rt_msghdr>() == RT_MSGHDR_SIZE);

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
            self.0 = -1;
        }
    }
}

fn set_cloexec_and_nonblock(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is an open file descriptor owned by the caller.
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is open and `FD_CLOEXEC` is a valid `F_SETFD` flag.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is an open file descriptor owned by the caller.
    let fl_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is open and `O_NONBLOCK` is a valid `F_SETFL` flag.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn create_nonblocking_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1_i32; 2];
    // SAFETY: `fds` is a valid 2-element stack array for `pipe`.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let [read_raw, write_raw] = fds;
    let read_fd = OwnedFd(read_raw);
    let write_fd = OwnedFd(write_raw);
    set_cloexec_and_nonblock(read_fd.as_raw())?;
    set_cloexec_and_nonblock(write_fd.as_raw())?;
    Ok((read_fd, write_fd))
}

fn open_pf_route_socket() -> io::Result<Option<OwnedFd>> {
    // SAFETY: Opens a raw routing socket closed deterministically on drop.
    let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::PermissionDenied
            || matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES))
        {
            return Ok(None);
        }
        return Err(err);
    }
    let owned = OwnedFd(raw);
    set_cloexec_and_nonblock(owned.as_raw())?;
    Ok(Some(owned))
}

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

#[repr(C)]
struct OpaqueCF(c_void);
type CFAllocatorRef = *const c_void;
type CFStringRef = *const OpaqueCF;
type CFArrayRef = *const OpaqueCF;
type CFRunLoopRef = *mut OpaqueCF;
type CFRunLoopSourceRef = *mut OpaqueCF;
type SCDynamicStoreRef = *mut OpaqueCF;
type CFIndex = isize;

#[repr(C)]
struct SCDynamicStoreContext {
    version: CFIndex,
    info: *mut c_void,
    retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    release: Option<unsafe extern "C" fn(*const c_void)>,
    copy_description: Option<unsafe extern "C" fn(*const c_void) -> CFStringRef>,
}

type SCDynamicStoreCallBack = Option<
    unsafe extern "C" fn(store: SCDynamicStoreRef, changed_keys: CFArrayRef, info: *mut c_void),
>;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeArrayCallBacks: c_void;
    static kCFRunLoopDefaultMode: CFStringRef;

    fn CFStringCreateWithCString(
        alloc: CFAllocatorRef,
        c_str: *const libc::c_char,
        encoding: u32,
    ) -> CFStringRef;
    fn CFArrayCreate(
        alloc: CFAllocatorRef,
        values: *const *const c_void,
        num_values: CFIndex,
        call_backs: *const c_void,
    ) -> CFArrayRef;
    fn CFRetain(cf: *const c_void) -> *const c_void;
    fn CFRelease(cf: *const c_void);
    fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    fn CFRunLoopRemoveSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    fn CFRunLoopSourceInvalidate(source: CFRunLoopSourceRef);
    fn CFRunLoopRunInMode(mode: CFStringRef, seconds: f64, return_after_source_handled: u8) -> i32;
    fn CFRunLoopStop(rl: CFRunLoopRef);
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        allocator: CFAllocatorRef,
        name: CFStringRef,
        callout: SCDynamicStoreCallBack,
        context: *mut SCDynamicStoreContext,
    ) -> SCDynamicStoreRef;
    fn SCDynamicStoreSetNotificationKeys(
        store: SCDynamicStoreRef,
        keys: CFArrayRef,
        patterns: CFArrayRef,
    ) -> u8;
    fn SCDynamicStoreCreateRunLoopSource(
        allocator: CFAllocatorRef,
        store: SCDynamicStoreRef,
        order: CFIndex,
    ) -> CFRunLoopSourceRef;
}

pub fn if_nametoindex(name: &str) -> io::Result<InterfaceIndex> {
    validate_interface_name(name)?;
    let c_name = CString::new(name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name contains interior NUL byte",
        )
    })?;
    // SAFETY: `c_name` is a valid NUL-terminated C string.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("macOS network interface '{name}' not found"),
        ));
    }
    Ok(InterfaceIndex(idx))
}

pub fn bind_fd_to_interface(
    fd: RawFd,
    iface: &OsInterfaceInfo,
    family: SocketFamily,
) -> io::Result<()> {
    validate_interface_info(iface)?;
    let idx: libc::c_uint = iface.index.0;
    let optlen = libc::socklen_t::try_from(core::mem::size_of::<libc::c_uint>()).unwrap_or(4);
    let (level, optname) = match family {
        SocketFamily::Ipv4 => (libc::IPPROTO_IP, libc::IP_BOUND_IF),
        SocketFamily::Ipv6 => (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF),
    };
    // SAFETY: `fd` is a valid socket fd and `idx` is 4-byte aligned stack storage.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&raw const idx).cast::<libc::c_void>(),
            optlen,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn verify_fd_bound_to_interface(
    fd: RawFd,
    iface: &OsInterfaceInfo,
    family: SocketFamily,
) -> io::Result<()> {
    validate_interface_info(iface)?;
    let mut bound_idx: libc::c_uint = 0;
    let mut optlen = libc::socklen_t::try_from(core::mem::size_of::<libc::c_uint>()).unwrap_or(4);
    let (level, optname) = match family {
        SocketFamily::Ipv4 => (libc::IPPROTO_IP, libc::IP_BOUND_IF),
        SocketFamily::Ipv6 => (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF),
    };
    // SAFETY: `fd` is a valid socket fd and `bound_idx` is 4-byte aligned stack storage.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            optname,
            (&raw mut bound_idx).cast::<libc::c_void>(),
            &raw mut optlen,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(optlen).unwrap_or(0) < core::mem::size_of::<libc::c_uint>()
        || bound_idx != iface.index.0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "socket IP_BOUND_IF/IPV6_BOUND_IF mismatch: bound to {bound_idx}, expected {} ('{}')",
                iface.index.0, iface.name
            ),
        ));
    }
    Ok(())
}

pub fn list_network_interfaces() -> io::Result<Vec<OsInterfaceInfo>> {
    let mut ifap: *mut libc::ifaddrs = core::ptr::null_mut();
    // SAFETY: `ifap` receives a heap-allocated `ifaddrs` linked list freed unconditionally below.
    let rc = unsafe { libc::getifaddrs(&raw mut ifap) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut by_name: BTreeMap<String, OsInterfaceInfo> = BTreeMap::new();
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the linked list owned until `freeifaddrs`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() {
            // SAFETY: `ifa_name` is a NUL-terminated interface name string.
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: `ifa_name` is NUL-terminated for `if_nametoindex`.
            let index = unsafe { libc::if_nametoindex(ifa.ifa_name) };
            if index == 0 {
                cur = ifa.ifa_next;
                continue;
            }
            let is_up = (ifa.ifa_flags & u32::try_from(libc::IFF_UP).unwrap_or(1)) != 0;
            let entry = by_name
                .entry(name.clone())
                .or_insert_with(|| OsInterfaceInfo {
                    index: InterfaceIndex(index),
                    name,
                    is_up,
                    ipv4_addrs: Vec::new(),
                    ipv6_addrs: Vec::new(),
                    dns_servers: Vec::new(),
                    os_luid: None,
                    os_guid: None,
                });
            entry.is_up |= is_up;

            if !ifa.ifa_addr.is_null() {
                // SAFETY: `ifa_addr` points to a kernel-allocated `sockaddr`.
                let sa_family = unsafe { (*ifa.ifa_addr).sa_family };
                if i32::from(sa_family) == libc::AF_INET {
                    // SAFETY: `sa_family == AF_INET` guarantees `ifa_addr` points to `sockaddr_in`.
                    let sin = unsafe { ifa.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned() };
                    let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                    if !entry.ipv4_addrs.contains(&ip) {
                        entry.ipv4_addrs.push(ip);
                    }
                } else if i32::from(sa_family) == libc::AF_INET6 {
                    // SAFETY: `sa_family == AF_INET6` guarantees `ifa_addr` points to `sockaddr_in6`.
                    let sin6 =
                        unsafe { ifa.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned() };
                    let ip = strip_kame_ipv6_scope_id(sin6.sin6_addr.s6_addr);
                    if !entry.ipv6_addrs.contains(&ip) {
                        entry.ipv6_addrs.push(ip);
                    }
                }
            }
        }
        cur = ifa.ifa_next;
    }

    if !ifap.is_null() {
        // SAFETY: `ifap` was returned by `getifaddrs` and is freed exactly once here.
        unsafe { libc::freeifaddrs(ifap) };
    }

    let resolv_conf = std::fs::read_to_string("/var/run/resolv.conf")
        .or_else(|_| std::fs::read_to_string("/etc/resolv.conf"))
        .ok();
    let mut out: Vec<OsInterfaceInfo> = by_name.into_values().collect();
    if let Some(ref rc) = resolv_conf {
        for entry in &mut out {
            if entry.is_up
                && entry.name != "lo0"
                && (!entry.ipv4_addrs.is_empty() || !entry.ipv6_addrs.is_empty())
            {
                entry.dns_servers = parse_resolv_conf_dns(rc, &entry.name, entry.index.0);
            }
        }
    }
    out.sort_by_key(|i| i.index.0);
    Ok(out)
}

struct CallbackState {
    tx: mpsc::Sender<OsInterfaceEvent>,
    prev_snapshot: std::sync::Mutex<Vec<OsInterfaceInfo>>,
    has_pf_route: bool,
}

unsafe extern "C" fn sc_dynamic_store_callback(
    _store: SCDynamicStoreRef,
    _changed_keys: CFArrayRef,
    info: *mut c_void,
) {
    if info.is_null() {
        return;
    }
    // SAFETY: `info` points to an `Arc<CallbackState>` whose strong count is held by `PlatformWatcher`
    // until after the runloop and optional route watcher thread exit.
    let state = unsafe { &*(info.cast::<CallbackState>()) };
    if let Ok(next_snapshot) = list_network_interfaces()
        && let Ok(mut prev) = state.prev_snapshot.lock()
    {
        let diffs = diff_interface_snapshots(&prev, &next_snapshot);
        if diffs.is_empty() {
            if !state.has_pf_route {
                let _ = state.tx.send(OsInterfaceEvent {
                    kind: InterfaceEventKind::SnapshotRefresh,
                    interface_name: None,
                    index: None,
                    snapshot: next_snapshot.clone(),
                });
            }
        } else {
            for (kind, interface_name, index) in diffs {
                let _ = state.tx.send(OsInterfaceEvent {
                    kind,
                    interface_name,
                    index,
                    snapshot: next_snapshot.clone(),
                });
            }
        }
        *prev = next_snapshot;
    }
}

fn pf_route_watch_loop(route_fd: OwnedFd, pipe_read: OwnedFd, state: Arc<CallbackState>) {
    let mut recv_buf = [0_u8; 8192];
    loop {
        let mut fds = [
            libc::pollfd {
                fd: route_fd.as_raw(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: pipe_read.as_raw(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` points to two valid open file descriptors for `poll`.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            let _ = state.tx.send(OsInterfaceEvent {
                kind: InterfaceEventKind::WatcherError,
                interface_name: None,
                index: None,
                snapshot: Vec::new(),
            });
            break;
        }
        let [route_pfd, pipe_pfd] = fds;
        if (pipe_pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            break;
        }
        if (route_pfd.revents & libc::POLLNVAL) != 0 {
            let _ = state.tx.send(OsInterfaceEvent {
                kind: InterfaceEventKind::WatcherError,
                interface_name: None,
                index: None,
                snapshot: Vec::new(),
            });
            break;
        }
        if (route_pfd.revents & (libc::POLLIN | libc::POLLERR)) != 0 {
            let mut saw_change = false;
            let mut force_resync = (route_pfd.revents & libc::POLLERR) != 0;
            let mut route_events: BTreeSet<(Option<InterfaceIndex>, bool)> = BTreeSet::new();
            loop {
                // SAFETY: `route_fd` is valid and `recv_buf` is valid writable storage.
                let n = unsafe {
                    libc::recv(
                        route_fd.as_raw(),
                        recv_buf.as_mut_ptr().cast::<libc::c_void>(),
                        recv_buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::Interrupted
                    {
                        break;
                    }
                    if err.raw_os_error() == Some(libc::ENOBUFS) {
                        saw_change = true;
                        force_resync = true;
                        break;
                    }
                    let _ = state.tx.send(OsInterfaceEvent {
                        kind: InterfaceEventKind::WatcherError,
                        interface_name: None,
                        index: None,
                        snapshot: Vec::new(),
                    });
                    return;
                }
                if n == 0 {
                    break;
                }
                saw_change = true;
                if let Ok(len) = usize::try_from(n)
                    && let Some(packet) = recv_buf.get(..len)
                {
                    match parse_bsd_route_messages(packet) {
                        Ok(msgs) => {
                            for msg in msgs {
                                let _ = route_events.insert((msg.index, msg.is_default_route));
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

            if saw_change && (force_resync || !route_events.is_empty()) {
                match list_network_interfaces() {
                    Ok(next_snapshot) => {
                        if let Ok(mut prev) = state.prev_snapshot.lock() {
                            let diffs = diff_interface_snapshots(&prev, &next_snapshot);
                            if force_resync {
                                let _ = state.tx.send(OsInterfaceEvent {
                                    kind: InterfaceEventKind::SnapshotRefresh,
                                    interface_name: None,
                                    index: None,
                                    snapshot: next_snapshot.clone(),
                                });
                            } else {
                                for (kind, interface_name, index) in diffs {
                                    let _ = state.tx.send(OsInterfaceEvent {
                                        kind,
                                        interface_name,
                                        index,
                                        snapshot: next_snapshot.clone(),
                                    });
                                }
                                for (index, is_default_route) in route_events {
                                    let _ = state.tx.send(OsInterfaceEvent {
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
                            *prev = next_snapshot;
                        }
                    }
                    Err(_) => {
                        let _ = state.tx.send(OsInterfaceEvent {
                            kind: InterfaceEventKind::WatcherError,
                            interface_name: None,
                            index: None,
                            snapshot: Vec::new(),
                        });
                        return;
                    }
                }
            }
        }
    }
}

pub struct PlatformWatcher {
    run_loop: Arc<AtomicPtr<OpaqueCF>>,
    stop_flag: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    route_stop_pipe: Option<OwnedFd>,
    route_thread: Option<JoinHandle<()>>,
}

impl PlatformWatcher {
    pub fn spawn(tx: mpsc::Sender<OsInterfaceEvent>) -> io::Result<Self> {
        let initial = list_network_interfaces()?;
        let route_socket = open_pf_route_socket()?;
        let has_pf_route = route_socket.is_some();
        let state = Arc::new(CallbackState {
            tx,
            prev_snapshot: std::sync::Mutex::new(initial),
            has_pf_route,
        });
        let run_loop = Arc::new(AtomicPtr::new(core::ptr::null_mut()));
        let rl_clone = Arc::clone(&run_loop);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let (ready_tx, ready_rx) = mpsc::channel();

        let sc_state = Arc::clone(&state);
        let thread = thread::Builder::new()
            .name("bt-sys-scdynamicstore".to_owned())
            .spawn(move || {
                run_sc_loop(sc_state, rl_clone, stop_clone, ready_tx);
            })?;

        match ready_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let _ = thread.join();
                return Err(err);
            }
            Err(_) => {
                let _ = thread.join();
                return Err(io::Error::other(
                    "SCDynamicStore watcher thread exited during startup",
                ));
            }
        }

        let mut watcher = Self {
            run_loop,
            stop_flag,
            thread: Some(thread),
            route_stop_pipe: None,
            route_thread: None,
        };

        if let Some(route_fd) = route_socket {
            let (pipe_read, pipe_write) = create_nonblocking_cloexec_pipe()?;
            let route_state = Arc::clone(&state);
            let r_thread = thread::Builder::new()
                .name("bt-sys-pfroute".to_owned())
                .spawn(move || {
                    pf_route_watch_loop(route_fd, pipe_read, route_state);
                })?;
            watcher.route_stop_pipe = Some(pipe_write);
            watcher.route_thread = Some(r_thread);
        }

        Ok(watcher)
    }
}

impl Drop for PlatformWatcher {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(pipe_write) = self.route_stop_pipe.take() {
            let byte = [1_u8; 1];
            // SAFETY: `pipe_write` is an open pipe descriptor waking `pf_route_watch_loop`.
            unsafe {
                let _ = libc::write(pipe_write.as_raw(), byte.as_ptr().cast::<libc::c_void>(), 1);
            }
        }
        if let Some(handle) = self.route_thread.take() {
            let _ = handle.join();
        }
        let rl = self.run_loop.load(Ordering::Acquire);
        if !rl.is_null() {
            // SAFETY: `rl` was retained with `CFRetain` before publication and is only released after `join()`.
            unsafe { CFRunLoopStop(rl) };
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let retained_rl = self.run_loop.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !retained_rl.is_null() {
            // SAFETY: Worker thread has joined; balance the `CFRetain` performed in `run_sc_loop`.
            unsafe { CFRelease(retained_rl.cast()) };
        }
    }
}

fn run_sc_loop(
    state: Arc<CallbackState>,
    run_loop_slot: Arc<AtomicPtr<OpaqueCF>>,
    stop_flag: Arc<AtomicBool>,
    ready_tx: mpsc::Sender<io::Result<()>>,
) {
    let raw_state = Arc::into_raw(state);
    let mut ctx = SCDynamicStoreContext {
        version: 0,
        info: raw_state.cast_mut().cast::<c_void>(),
        retain: None,
        release: None,
        copy_description: None,
    };

    // SAFETY: Creates a CoreFoundation string for the dynamic store name.
    let store_name = unsafe {
        CFStringCreateWithCString(
            core::ptr::null(),
            c"bt-sys-interface-watcher".as_ptr(),
            K_CF_STRING_ENCODING_UTF8,
        )
    };
    if store_name.is_null() {
        let _ = ready_tx.send(Err(io::Error::other("CFStringCreateWithCString failed")));
        // SAFETY: Reclaims `raw_state` on early exit.
        unsafe { drop(Arc::from_raw(raw_state)) };
        return;
    }

    // SAFETY: `store_name` and `ctx` are valid for `SCDynamicStoreCreate`.
    let store = unsafe {
        SCDynamicStoreCreate(
            core::ptr::null(),
            store_name,
            Some(sc_dynamic_store_callback),
            &raw mut ctx,
        )
    };
    // SAFETY: `store_name` is non-null and owned here.
    unsafe { CFRelease(store_name.cast()) };

    if store.is_null() {
        let _ = ready_tx.send(Err(io::Error::other("SCDynamicStoreCreate failed")));
        // SAFETY: Reclaims `raw_state` on early exit.
        unsafe { drop(Arc::from_raw(raw_state)) };
        return;
    }

    // Cover BOTH IPv4 and IPv6 SystemConfiguration keys (interface + global + link state).
    let pattern_cstrs = [
        c"State:/Network/Interface/.*/IPv4",
        c"State:/Network/Interface/.*/IPv6",
        c"State:/Network/Global/IPv4",
        c"State:/Network/Global/IPv6",
        c"State:/Network/Interface/.*/Link",
    ];
    let mut cf_patterns: Vec<CFStringRef> = Vec::with_capacity(pattern_cstrs.len());
    for pat in pattern_cstrs {
        // SAFETY: `pat` is a valid NUL-terminated UTF-8 literal.
        let s = unsafe {
            CFStringCreateWithCString(core::ptr::null(), pat.as_ptr(), K_CF_STRING_ENCODING_UTF8)
        };
        if !s.is_null() {
            cf_patterns.push(s);
        }
    }
    let ptrs: Vec<*const c_void> = cf_patterns.iter().map(|&s| s.cast::<c_void>()).collect();
    // SAFETY: `ptrs` contains `ptrs.len()` valid `CFStringRef` entries.
    let pattern_array = unsafe {
        CFArrayCreate(
            core::ptr::null(),
            ptrs.as_ptr(),
            CFIndex::try_from(ptrs.len()).unwrap_or(0),
            &raw const kCFTypeArrayCallBacks,
        )
    };
    for s in cf_patterns {
        // SAFETY: `pattern_array` retained each `CFStringRef`, so releasing our local reference is safe.
        unsafe { CFRelease(s.cast()) };
    }

    if pattern_array.is_null() {
        let _ = ready_tx.send(Err(io::Error::other(
            "CFArrayCreate failed for SCDynamicStore patterns",
        )));
        // SAFETY: Release `store` and reclaim `raw_state`.
        unsafe {
            CFRelease(store.cast());
            drop(Arc::from_raw(raw_state));
        }
        return;
    }

    // SAFETY: `store` and `pattern_array` are valid CoreFoundation objects.
    let ok = unsafe { SCDynamicStoreSetNotificationKeys(store, core::ptr::null(), pattern_array) };
    // SAFETY: `pattern_array` is no longer needed after `SCDynamicStoreSetNotificationKeys`.
    unsafe { CFRelease(pattern_array.cast()) };
    if ok == 0 {
        let _ = ready_tx.send(Err(io::Error::other(
            "SCDynamicStoreSetNotificationKeys failed",
        )));
        // SAFETY: Release `store` and reclaim `raw_state`.
        unsafe {
            CFRelease(store.cast());
            drop(Arc::from_raw(raw_state));
        }
        return;
    }

    // SAFETY: `store` is a valid `SCDynamicStoreRef`.
    let source = unsafe { SCDynamicStoreCreateRunLoopSource(core::ptr::null(), store, 0) };
    if source.is_null() {
        let _ = ready_tx.send(Err(io::Error::other(
            "SCDynamicStoreCreateRunLoopSource failed",
        )));
        // SAFETY: Release `store` and reclaim `raw_state`.
        unsafe {
            CFRelease(store.cast());
            drop(Arc::from_raw(raw_state));
        }
        return;
    }

    // SAFETY: Running on this dedicated worker thread; retain `rl` for safe cross-thread `CFRunLoopStop`.
    let rl = unsafe {
        let rl = CFRunLoopGetCurrent();
        CFRetain(rl.cast());
        CFRunLoopAddSource(rl, source, kCFRunLoopDefaultMode);
        run_loop_slot.store(rl, Ordering::Release);
        rl
    };
    let _ = ready_tx.send(Ok(()));

    while !stop_flag.load(Ordering::Acquire) {
        // SAFETY: Runs default runloop mode for up to 250ms so fast `Drop` cannot deadlock before entry.
        unsafe {
            let _ = CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.25, 0);
        }
    }

    // SAFETY: Remove and invalidate `source` before releasing `store` and `raw_state` so zero callbacks can fire.
    unsafe {
        CFRunLoopRemoveSource(rl, source, kCFRunLoopDefaultMode);
        CFRunLoopSourceInvalidate(source);
        CFRelease(source.cast());
        CFRelease(store.cast());
        drop(Arc::from_raw(raw_state));
    }
}
