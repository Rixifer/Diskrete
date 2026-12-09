//! Negative-canary verification helper (`diskrete-wfp-helper::canary`).
//!
//! Attempts a non-loopback, non-VPN outbound TCP connection to a reserved RFC 5737
//! documentation address (`192.0.2.1:9`) when persistent WFP block filters are active
//! without a matching permit, confirming the kernel blocks it (`WSAEACCES` / error).

use std::io;

use serde::{Deserialize, Serialize};

/// Outcome of running the negative WFP kill-switch canary probe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryResult {
    pub blocked: bool,
    pub os_error: Option<i32>,
    pub detail: String,
}

#[cfg(windows)]
mod platform {
    use core::mem::size_of;
    use std::io;

    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, FIONBIO, IN_ADDR, INVALID_SOCKET, SO_ERROR, SOCK_STREAM, SOCKADDR, SOCKADDR_IN,
        SOCKET, SOCKET_ERROR, SOL_SOCKET, TIMEVAL, WSACleanup, WSADATA, WSAEACCES, WSAEWOULDBLOCK,
        WSAGetLastError, WSAStartup, closesocket, connect, getsockopt, ioctlsocket, select, socket,
    };

    use super::CanaryResult;

    struct WsaGuard;
    impl Drop for WsaGuard {
        fn drop(&mut self) {
            // SAFETY: Balances successful `WSAStartup` call.
            unsafe {
                let _ = WSACleanup();
            }
        }
    }

    struct SocketGuard(SOCKET);
    impl Drop for SocketGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_SOCKET {
                // SAFETY: `self.0` is an owned Winsock socket handle.
                unsafe {
                    let _ = closesocket(self.0);
                }
                self.0 = INVALID_SOCKET;
            }
        }
    }

    #[repr(C)]
    struct SingleFdSet {
        fd_count: u32,
        fd_array: [SOCKET; 1],
    }

    pub(super) fn run_negative_canary_impl() -> io::Result<CanaryResult> {
        let mut wsa = WSADATA::default();
        // SAFETY: `wsa` is valid stack storage for Winsock 2.2 initialization.
        let rc = unsafe { WSAStartup(0x0202, &raw mut wsa) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let _wsa_guard = WsaGuard;

        // SAFETY: Creates a standard IPv4 TCP socket closed unconditionally by `SocketGuard`.
        let sock = unsafe { socket(AF_INET.into(), SOCK_STREAM, 0) };
        if sock == INVALID_SOCKET {
            // SAFETY: Reads thread-local Winsock error code.
            let err = unsafe { WSAGetLastError() };
            return Ok(CanaryResult {
                blocked: err == WSAEACCES,
                os_error: Some(err),
                detail: format!("socket() failed with Winsock error {err}"),
            });
        }
        let sock_guard = SocketGuard(sock);

        let mut nonblocking: u32 = 1;
        // SAFETY: `sock_guard.0` is a live socket and `nonblocking` is a valid `u32` flag.
        let ioctl_rc = unsafe { ioctlsocket(sock_guard.0, FIONBIO, &raw mut nonblocking) };
        if ioctl_rc == SOCKET_ERROR {
            // SAFETY: Reads thread-local Winsock error code.
            let err = unsafe { WSAGetLastError() };
            return Err(io::Error::from_raw_os_error(err));
        }

        // RFC 5737 TEST-NET-1 `192.0.2.1:9` (discard port; never routes over public internet).
        let addr = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 9_u16.to_be(),
            sin_addr: IN_ADDR {
                S_un: windows_sys::Win32::Networking::WinSock::IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes([192, 0, 2, 1]),
                },
            },
            sin_zero: [0; 8],
        };
        let addr_len = i32::try_from(size_of::<SOCKADDR_IN>()).unwrap_or(16);
        // SAFETY: `sock_guard.0` is a live socket and `addr` is a valid `SOCKADDR_IN`.
        let conn_rc =
            unsafe { connect(sock_guard.0, (&raw const addr).cast::<SOCKADDR>(), addr_len) };
        if conn_rc == 0 {
            return Ok(CanaryResult {
                blocked: false,
                os_error: None,
                detail: "unexpected TCP connect() success to 192.0.2.1:9".to_owned(),
            });
        }

        // SAFETY: Reads thread-local Winsock error code.
        let mut err = unsafe { WSAGetLastError() };
        if err == WSAEWOULDBLOCK {
            let mut write_fds = SingleFdSet {
                fd_count: 1,
                fd_array: [sock_guard.0],
            };
            let mut except_fds = SingleFdSet {
                fd_count: 1,
                fd_array: [sock_guard.0],
            };
            let tv = TIMEVAL {
                tv_sec: 0,
                tv_usec: 300_000,
            };
            // SAFETY: `write_fds`, `except_fds`, and `tv` match Win32 `fd_set` / `timeval` layout.
            let sel = unsafe {
                select(
                    0,
                    core::ptr::null_mut(),
                    (&raw mut write_fds).cast(),
                    (&raw mut except_fds).cast(),
                    &raw const tv,
                )
            };
            if sel > 0 {
                let mut so_err: i32 = 0;
                let mut opt_len = i32::try_from(size_of::<i32>()).unwrap_or(4);
                // SAFETY: `sock_guard.0` is live and `so_err` is writable stack storage.
                if unsafe {
                    getsockopt(
                        sock_guard.0,
                        SOL_SOCKET,
                        SO_ERROR,
                        (&raw mut so_err).cast::<u8>(),
                        &raw mut opt_len,
                    )
                } == 0
                {
                    err = so_err;
                }
            }
        }

        let blocked = err == WSAEACCES;
        Ok(CanaryResult {
            blocked,
            os_error: Some(err),
            detail: if blocked {
                format!("kernel WFP blocked outbound canary with WSAEACCES ({err})")
            } else if err == WSAEWOULDBLOCK {
                "canary timed out waiting on connect (not immediately blocked by WFP)".to_owned()
            } else {
                format!("outbound canary connect returned Winsock error {err}")
            },
        })
    }
}

/// Runs a non-loopback negative canary probe (`192.0.2.1:9`) verifying kernel WFP enforcement.
pub fn run_negative_canary() -> io::Result<CanaryResult> {
    #[cfg(windows)]
    {
        platform::run_negative_canary_impl()
    }
    #[cfg(not(windows))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WFP negative canary is only available on Windows",
        ))
    }
}
