//! OS syscall isolation crate (`bt-sys`).
//!
//! This is the **sole** crate in the workspace permitted to contain `unsafe`
//! code (audited, wrapped in safe abstractions, and checked under `miri`).
//! Implements OS interface/route watchers, socket device binding, advisory file
//! locking, confined filesystem operations, process hygiene, OS sandboxing
//! (Landlock, Seccomp-BPF, Windows mitigations/Job Objects/LPAC, macOS Seatbelt),
//! native OS keystores (Windows DPAPI, macOS Keychain, Linux Secret Service),
//! and owner-only local IPC.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::ptr::NonNull;

pub mod bsd_route;
pub mod fs;
pub mod fs_identity;
pub mod hygiene;
pub mod ipc;
pub mod keystore;
#[cfg(target_os = "linux")]
mod keystore_linux;
#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
mod keystore_linux;
#[cfg(target_os = "macos")]
mod keystore_macos;
pub mod lock;
pub mod net;
#[cfg(target_os = "linux")]
mod net_linux;
#[cfg(target_os = "macos")]
mod net_macos;
#[cfg(windows)]
mod net_windows;
pub mod netlink;
pub mod process;
pub mod sandbox;
pub mod sandbox_linux;
pub mod sandbox_macos;
#[cfg(windows)]
pub mod sandbox_windows;

pub use fs_identity::{
    OsFileIdentity, OsFileKey, hardlink_confined_noreplace, is_hardlink_unsupported_error,
    query_dir_device_id, query_file_identity_confined, query_file_identity_from_file,
    query_file_identity_path,
};
pub use ipc::{
    DEFAULT_WFP_HELPER_PIPE, LocalIpcEndpoint, LocalIpcListener, LocalIpcStream,
    probe_wfp_helper_status_json,
};
pub use lock::{AdvisoryFileLock, is_lock_contention_error};
pub use net::{
    InterfaceEventKind, InterfaceWatcher, OsInterfaceEvent, OsInterfaceInfo, SocketFamily,
    diff_interface_snapshots, find_network_interface, if_nametoindex, list_network_interfaces,
    verify_linux_netns_isolated, verify_local_addr_on_interface,
};
#[cfg(unix)]
pub use net::{
    bind_fd_to_interface, bind_socket_to_interface, bind_socket_to_interface_source,
    socket_local_addr_fd, verify_socket_bound_to_interface,
};
#[cfg(windows)]
pub use net::{
    bind_raw_socket_to_interface, bind_socket_to_interface, bind_socket_to_interface_source,
    socket_local_addr_raw, verify_socket_bound_to_interface,
};
pub use sandbox::{
    ConfinedChild, SandboxPolicy, SandboxReport, SandboxRole, SandboxTier,
    apply_current_process_sandbox, spawn_confined_child,
};

/// Platform-agnostic network interface index wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceIndex(pub u32);

impl InterfaceIndex {
    /// Wraps a non-zero OS interface index, returning `None` for `0`.
    #[must_use]
    pub const fn new(raw: u32) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }
}

/// Advisory lock mode for daemon single-instance enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvisoryLockMode {
    Shared,
    Exclusive,
}

/// Minimal Miri-checked aligned raw slice reader helper used to verify unsafe
/// pointer invariants in CI without relying on platform syscalls.
///
/// # Safety
/// Caller guarantees `ptr` is valid for reads of `len` bytes for the duration
/// of the call and properly initialized.
pub unsafe fn read_checked_bytes(ptr: NonNull<u8>, len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    // SAFETY: Caller upholds validity and initialization for `len` bytes.
    let slice = unsafe { core::slice::from_raw_parts(ptr.as_ptr(), len) };
    slice.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_smoke_read_checked_bytes() {
        let data = [0x10_u8, 0x20, 0x30, 0x40];
        let Some(ptr) = NonNull::new(data.as_ptr().cast_mut()) else {
            panic!("stack array pointer must be non-null");
        };
        // SAFETY: `data` is live and initialized for `data.len()` bytes.
        let copied = unsafe { read_checked_bytes(ptr, data.len()) };
        assert_eq!(copied, data);

        // SAFETY: zero-length read does not dereference `ptr`.
        let empty = unsafe { read_checked_bytes(ptr, 0) };
        assert!(empty.is_empty());
    }

    #[cfg(not(miri))]
    #[test]
    fn os_enumerate_loopback_interface_and_index() {
        let Ok(list) = list_network_interfaces() else {
            panic!("OS interface enumeration must succeed");
        };
        assert!(
            !list.is_empty(),
            "host must report at least loopback interface"
        );
        let Some(loopback) = list.iter().find(|iface| {
            iface.is_up
                && (iface.ipv4_addrs.contains(&std::net::Ipv4Addr::LOCALHOST)
                    || iface.ipv6_addrs.contains(&std::net::Ipv6Addr::LOCALHOST))
        }) else {
            panic!("host must have an active loopback interface");
        };

        let resolved_idx = if_nametoindex(&loopback.name).unwrap_or(loopback.index);
        assert_ne!(resolved_idx.0, 0);
        assert_eq!(resolved_idx, loopback.index);

        let Ok(Some(found)) = find_network_interface(&loopback.name) else {
            panic!("loopback interface lookup must succeed");
        };
        assert_eq!(found.index, loopback.index);
    }

    #[cfg(not(miri))]
    #[test]
    fn os_advisory_file_lock_exclusive_and_shared_contention() {
        let uniq = format!(
            "bt-sys-lock-test-{}-{}.lock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let path = std::env::temp_dir().join(uniq);

        let Ok(ex1) = AdvisoryFileLock::try_open_and_lock(&path, AdvisoryLockMode::Exclusive)
        else {
            panic!("first exclusive lock must succeed");
        };
        let ex2 = AdvisoryFileLock::try_open_and_lock(&path, AdvisoryLockMode::Exclusive);
        match ex2 {
            Err(err) => assert!(
                is_lock_contention_error(&err),
                "expected contention error, got {err:?}"
            ),
            Ok(_) => panic!("second exclusive lock must fail while first is held"),
        }
        let sh_while_ex = AdvisoryFileLock::try_open_and_lock(&path, AdvisoryLockMode::Shared);
        assert!(
            sh_while_ex.is_err(),
            "shared lock must contend while exclusive lock is held"
        );

        assert!(ex1.unlock().is_ok());

        let Ok(sh1) = AdvisoryFileLock::try_open_and_lock(&path, AdvisoryLockMode::Shared) else {
            panic!("first shared lock must succeed");
        };
        let Ok(sh2) = AdvisoryFileLock::try_open_and_lock(&path, AdvisoryLockMode::Shared) else {
            panic!("concurrent shared lock must succeed");
        };
        let ex_while_sh = AdvisoryFileLock::try_open_and_lock(&path, AdvisoryLockMode::Exclusive);
        assert!(
            ex_while_sh.is_err(),
            "exclusive lock must contend while shared locks are held"
        );

        drop(sh1);
        drop(sh2);

        let Ok(ex3) = AdvisoryFileLock::try_open_and_lock(&path, AdvisoryLockMode::Exclusive)
        else {
            panic!("exclusive lock must succeed after shared locks drop");
        };
        drop(ex3);
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(not(miri))]
    #[test]
    fn os_interface_watcher_spawns_and_drops_cleanly() {
        let Ok(watcher) = InterfaceWatcher::spawn() else {
            panic!("InterfaceWatcher must spawn cleanly");
        };
        let Ok(snap) = watcher.snapshot() else {
            panic!("snapshot must succeed");
        };
        assert!(!snap.is_empty());
        let _ = watcher.try_recv();
    }

    #[cfg(all(not(miri), target_os = "linux"))]
    #[test]
    fn linux_bind_fd_to_loopback_and_fail_closed_when_down() {
        let Ok(list) = list_network_interfaces() else {
            panic!("interface enumeration must succeed");
        };
        let Some(lo) = list.iter().find(|i| i.name == "lo" && i.is_up) else {
            panic!("loopback interface lo must exist");
        };
        // SAFETY: Opens a temporary UDP socket fd closed unconditionally below.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0);

        // SAFETY: `fd` is a live open socket descriptor for the duration of this test.
        let borrowed = unsafe { std::os::unix::io::BorrowedFd::borrow_raw(fd) };
        let bind_res = bind_socket_to_interface_source(&borrowed, lo, SocketFamily::Ipv4, 0);
        assert!(bind_res.is_ok(), "binding to lo must succeed: {bind_res:?}");

        let verify_res = verify_socket_bound_to_interface(&borrowed, lo);
        assert!(
            verify_res.is_ok(),
            "getsockname verify must succeed: {verify_res:?}"
        );

        let mut down_lo = lo.clone();
        down_lo.is_up = false;
        let down_res = bind_fd_to_interface(fd, &down_lo, SocketFamily::Ipv4);
        assert!(
            down_res.is_err(),
            "binding to down interface must fail closed"
        );

        // SAFETY: `fd` is owned locally and closed exactly once here.
        unsafe {
            let _ = libc::close(fd);
        }
    }

    #[cfg(all(not(miri), windows))]
    #[test]
    fn windows_bind_fails_closed_when_interface_is_down() {
        let Ok(list) = list_network_interfaces() else {
            panic!("interface enumeration must succeed");
        };
        let Some(iface) = list.iter().find(|i| i.is_up && !i.ipv4_addrs.is_empty()) else {
            panic!("expected at least one up IPv4 interface on Windows");
        };
        let mut down = iface.clone();
        down.is_up = false;
        let res = bind_raw_socket_to_interface(0, &down, SocketFamily::Ipv4);
        assert!(res.is_err(), "binding to down interface must fail closed");
    }
}
