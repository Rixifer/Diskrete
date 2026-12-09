# Windows `IP_UNICAST_IF` Live-Drop Empirical Test

Standalone zero-dependency probe testing Windows Winsock `IP_UNICAST_IF` (and `IP_IFLIST`)
behavior across disconnected, non-existent, cross-interface, and live-drop scenarios.

## Running

Non-elevated probes (Probes A, C, D, E, G):

```powershell
cargo run --manifest-path tests/windows_live_drop/Cargo.toml
cargo test --manifest-path tests/windows_live_drop/Cargo.toml
```

Elevated mid-flight adapter drop/re-enable probe (Probe F — requires Administrator):

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\windows_live_drop\run_live_drop.ps1 -AdapterName "<VPN_OR_ALT_ADAPTER>"
```

## Captured Empirical Results (Non-Elevated Run, `IsAdmin: False`, Windows x86_64)

Host topology during test:
- `ifIndex=15` (`Killer(R) Wi-Fi 7 ...`, `192.168.68.54`, `oper=5`, default route `GetBestRoute(198.51.100.1) -> 15`)
- `ifIndex=37` (`Hyper-V Virtual Ethernet Adapter`, `172.20.208.1`, `oper=5`, no default route)
- `ifIndex=2` / `7` (disconnected/non-operational adapters, `oper=0`, no active IPv4 in `GetIpAddrTable`)
- `ifIndex=99999` (non-existent interface index)

Observed behavior:
1. **Cross-interface egress with valid UP `IP_UNICAST_IF=37` (Probes E1–E5)**:
   - `setsockopt(IP_UNICAST_IF=37)` returned `Ok(())`.
   - Both UDP `sendto()` and TCP `connect()` to `192.168.68.54` (on `ifIndex=15`) and `198.51.100.1:9999` failed closed with `WSAENETUNREACH (10051)` — even with `bind(0.0.0.0)`.
2. **Down / Non-existent interface index (Probes A1–A2, C1–C3, D1, D3–D4)**:
   - `setsockopt(IP_UNICAST_IF=2)` and `setsockopt(IP_UNICAST_IF=99999)` failed with `WSAEINVAL (10022)` instead of putting the socket into a fail-closed dead state.
   - Any socket whose `setsockopt` fails or is bypassed falls back to the default UP interface (`ifIndex=15`) and leaks both UDP and TCP traffic.
3. **Receive-side behavior with `IP_UNICAST_IF=37` + `bind(0.0.0.0)` (Probes G1 vs G2)**:
   - **Probe G1 (`IP_UNICAST_IF` alone)**: A UDP socket with `IP_UNICAST_IF=37` and `bind(0.0.0.0)` **accepted** inbound datagrams arriving via `ifIndex=15` (`192.168.68.54`), confirming Microsoft's documentation that `IP_UNICAST_IF` does not filter receive traffic.
   - **Probe G2 (`IP_UNICAST_IF` + `IP_IFLIST=37`)**: Adding `IP_IFLIST` blocked the cross-interface receive (`recvfrom() -> None`).
4. **Mid-flight adapter drop/recreate (Probe F)**:
   - Requires Administrator elevation (`Disable-NetAdapter` / `Enable-NetAdapter`), so it could not be executed in the non-elevated test environment (`IsAdmin: False`).
5. **`getsockopt` kernel binding read-back (Probe H, `ifIndex=1` loopback & `ifIndex=15` UP Wi-Fi, IPv4 + IPv6)**:
   - **IPv4 `IP_UNICAST_IF` byte-order asymmetry**: `setsockopt(IPPROTO_IP, IP_UNICAST_IF)` takes `ifIndex.to_be()` (network byte order), whereas `getsockopt(IPPROTO_IP, IP_UNICAST_IF)` returns `ifIndex` in **host byte order** (`Ok(1)` on `ifIndex=1`, `Ok(15)` on `ifIndex=15`, and `Ok(0)` on unbound sockets).
   - **IPv4 UDP `IP_IFLIST` + `IP_GET_IFLIST`**: Setting `IP_IFLIST=1` and `IP_ADD_IFLIST=ifIndex` makes `getsockopt(IP_IFLIST)` return `Ok(1)` and `getsockopt(IP_GET_IFLIST)` return `Ok([ifIndex])`; unbound sockets return `IP_IFLIST=Ok(0)` and `IP_GET_IFLIST=Err(10022)`.
   - **TCP `connect` & `accept()` inheritance**: IPv4 TCP listeners, outbound connected sockets, and `accept()`ed child sockets directly inherit `IP_UNICAST_IF` (`Ok(1)` / `Ok(15)`).
   - **IPv6 parity (`::1`, `ifIndex=1`)**: `IPV6_UNICAST_IF` round-trips in host byte order (`Ok(1)`) across UDP, TCP listener, TCP connect, and `accept()`ed child sockets; `IPV6_IFLIST=Ok(1)` and `IPV6_GET_IFLIST=Ok([1])`.

## Verdict

**FAIL-OPEN** (for relying on `IP_UNICAST_IF` alone without `IP_IFLIST`, strict source-IP binding, active socket teardown on `NotifyIpInterfaceChange` / `NotifyRouteChange2`, and/or WFP kernel enforcement):
- `IP_UNICAST_IF` constrains egress on an UP interface while it remains valid, **but** fails open on receive when bound to `0.0.0.0` (Probe G1), fails with `WSAEINVAL (10022)` without locking the socket when the index is down/missing (Probes A/C/D), and still requires an elevated Probe F run (and/or an optional Windows Filtering Platform helper) to settle live adapter disappearance/recreation behavior.
