# `diskrete-wfp-helper` — Optional Elevated Windows Filtering Platform Kill-Switch Helper

`diskrete-wfp-helper` is an optional, standalone elevated Windows companion binary that enforces a kernel-level Windows Filtering Platform (WFP) fail-closed kill switch scoped to `diskreted.exe`.

## Why It Exists & Fail-Closed Semantics

Diskrete already binds sockets directly to the active VPN interface and suppresses non-tunnel address families inside `bt-net`. For users who want an additional OS-enforced kernel firewall backstop on Windows:

- **Persistent block-all rules (`FWPM_FILTER_FLAG_PERSISTENT`):** `install` (and `serve`) registers a Diskrete WFP provider, high-weight sublayer (`0xFF00`), and 4 persistent block-all filters on `ALE_AUTH_CONNECT_{V4,V6}` and `ALE_AUTH_RECV_ACCEPT_{V4,V6}` scoped strictly to the canonicalized `diskreted.exe` App ID (`FwpmGetAppIdFromFileName0`).
- **Fail-closed on crash or boot:** Because the block-all rules are persistent while loopback (`127.0.0.0/8`, `::1/128`) and active VPN interface LUID (`FWPM_CONDITION_IP_LOCAL_INTERFACE`) permits live inside a **dynamic** WFP session (`FWPM_SESSION_FLAG_DYNAMIC`), Windows BFE automatically deletes every permit rule if `diskrete-wfp-helper` crashes or has not yet started after reboot — leaving `diskreted.exe` blocked until the helper re-establishes the active VPN permit.
- **Authenticated local IPC:** The `serve` loop exposes a Windows Named Pipe (`\\.\pipe\diskrete-wfp-helper` by default) with `PIPE_REJECT_REMOTE_CLIENTS` and an explicit DACL allowing only the process owner, `BUILTIN\Administrators`, and `LocalSystem`.

## Subcommands

```powershell
# 1. Install persistent block-all rules for a specific diskreted.exe binary (elevated)
diskrete-wfp-helper install --exe "C:\Program Files\Diskrete\diskreted.exe"

# 2. Run the dynamic-session helper & Named Pipe IPC server (elevated)
diskrete-wfp-helper serve --exe "C:\Program Files\Diskrete\diskreted.exe"

# 3. Query helper & direct BFE filter verification over the Named Pipe (zero packets emitted)
diskrete-wfp-helper status

# 4. Run the elevated diagnostic negative canary probe inside diskrete-wfp-helper.exe
#    (attempts 192.0.2.1:9 and checks for WSAEACCES; note: matches helper App ID, not diskreted.exe)
diskrete-wfp-helper canary

# 5. Cleanly remove persistent filters, sublayer, and provider (elevated)
diskrete-wfp-helper uninstall
```

## Elevated Live Verification & DACL Notes

- **Zero-packet runtime audit:** `status` queries `FwpmFilterGetByKey0` directly in BFE to verify all 4 persistent block filters and the active dynamic session without sending any network probe.
- **Elevated live test suite:** To exercise live BFE filter installation, dynamic LUID permits, and `192.0.2.1:9` negative canary blocking from an Administrator PowerShell prompt:
  ```powershell
  cargo test --manifest-path tools/diskrete-wfp-helper/Cargo.toml -- --ignored
  ```
- **Named Pipe DACL & UAC boundary:** `serve` restricts the Named Pipe DACL to the helper process owner SID, `BUILTIN\Administrators`, and `LocalSystem`. Under UAC split-token elevation for the same user account, `diskreted` shares the owner SID and can query `status`; if `diskrete-wfp-helper` runs under `LocalSystem` as a service, non-administrator users cannot open the pipe unless explicitly granted access.

## Known Boundaries & Caveats

1. **App-ID path scoping boundary:** Persistent filters match the canonicalized filesystem path passed to `FwpmGetAppIdFromFileName0`. Replacing or relocating `diskreted.exe` requires re-running `install` (or restarting `serve`).
2. **Hyper-V / WSL2 layer-2 NAT caveat:** Windows Filtering Platform ALE layers inspect host-side socket authorizations for `diskreted.exe`. Traffic originating inside a separate Hyper-V VM or WSL2 bridged/NAT vSwitch is outside the host `diskreted.exe` App ID boundary unless Diskrete runs directly inside that guest or host.
