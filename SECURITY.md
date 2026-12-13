# Security Policy

## Reporting a Vulnerability

If you find a security vulnerability in Diskrete (such as a compartment bypass, DNS leak, auth/RBAC bug, path traversal, parser crash/DoS, or desktop IPC issue), open a private [GitHub Security Advisory](https://github.com/Rixifer/Diskrete/security/advisories/new) on `https://github.com/Rixifer/Diskrete`.

Include:

- The affected component (`bt-net`, `bt-api`, `bt-disk`, `ui/`, `src-tauri/`, etc.) and version or commit SHA.
- Your compartment setup (`vpn_interface`, `socks5_proxy`, `i2p_sam`, `clearnet`) and operating system.
- Minimal reproduction steps or a proof-of-concept input.

Please allow reasonable time for investigation and a patch before public disclosure. Non-security bugs belong in standard GitHub issues.

---

## Supported Versions

| Version | Status |
|---|---|
| `0.4.x` | Supported |
| `0.3.x` | Security fixes / upgrade recommended |

---

## Security Architecture

### No Ambient Networking Outside `bt-net`

[`clippy.toml`](clippy.toml) bans `std::net` and `tokio::net` sockets and DNS lookups across all crates outside `crates/bt-net/`. Tracker announces, peer traffic, DNS lookups, WebSeeds, RSS fetches, webhook deliveries, `diskrete-ctl check-release`, and opt-in release updater requests all route through `bt_net::NetTransport`.

### Zero Phone-Home & Opt-In Verified Updater

Clean startup performs zero background telemetry, analytics, or update requests (verified by `crates/bt-app/tests/integration/zero_phone_home.rs`). The `[updates]` section in `diskrete.toml` defaults to `auto_check_enabled = false`.

When a user triggers a check manually (`diskrete-ctl check-release` or desktop UI/API) or explicitly enables scheduled checks (`6` to `168` hours), manifest, signature, and artifact fetches route strictly over HTTPS through the active network compartment with SSRF, IDNA/punycode, embedded-credential, and redirect-downgrade guards, bounded payload sizes (`256 KiB` manifest, `4 KiB` signature, `256 MiB` artifact), and zero telemetry headers.

Manifests are verified strictly with `ed25519_dalek::VerifyingKey::verify_strict` against the compile-time pinned public key (`DISKRETE_PINNED_RELEASE_PUBKEY_HEX`, failing closed when unconfigured), with SemVer 2.0.0 anti-downgrade, `expires_at` expiry checks, and a persisted monotonic `min_seq` floor in SQLite `app_meta`. Downloaded installers stream to owner-only `<state_dir>/updates/<version>/<filename>.part`, unlink on any size or SHA-256 mismatch, and never auto-execute in the background. On standalone Windows and Linux AppImage desktop installs, an explicit user-triggered in-place install requires matching `target_triple` and `recommended_artifact`, a native OS confirmation dialog (outside WebView control) showing the exact version, filename, and SHA-256 prefix, and handle-pinned size and SHA-256 re-verification (`FILE_SHARE_READ`-only handle held across `CreateProcessW` on Windows; ancestor-symlink-free, owner-owned non-group/world-writable `0700` CSPRNG staging and atomic rename on Linux). Desktop folder reveal under `<state_dir>/updates/<version>/` rejects symlinks, reparse points, and `..` traversal. `/api/v1/system/updates*` requires `ManageUpdates` (`DesktopUi` or `Admin`), and `DesktopUi` is blocked with `403` from setting or clearing `manifest_url` (`Admin`-only).

### Memory Safety & Minimal `unsafe`

`#![forbid(unsafe_code)]` is enabled on 13 of 14 workspace crates and `src-tauri`. OS FFI is isolated to `crates/bt-sys` (covering process sandboxing, owner-only IPC, filesystem confinement, and local file-identity queries) and `tools/diskrete-wfp-helper`, both enforcing `#![deny(clippy::undocumented_unsafe_blocks)]`.

### Local IPC, Keystores, Declarative Secrets, RBAC & Sandboxing

Control between `diskreted`, `diskrete-ctl`, and `diskrete-desktop` uses authenticated owner-only Local IPC (`0600` Unix domain sockets or owner-ACL Windows Named Pipes) with zero localhost TCP ports open by default.

`diskrete-desktop` receives a confined `DesktopUi` credential (`0600` `desktop-ui.token`) that rejects hook and webhook edits, secret reads/writes, token management, quarantine release, external AV scans, escalated QR scopes (`Admin`, `DesktopUi`, `ArrAutomation`), `manifest_url` changes, and out-of-root mutations across torrents, categories (`save_path` and `temp_path`), watch folders (`dir` and `default_save_path`), RSS rules (`save_path`), torrent creator/importer, cluster relocation, and orphan scans.

Untrusted `.torrent`, RSS/XML, and archive header inspection runs in a capability-less `parser-worker`, external hooks execute in a separate `exec-launcher`, and OS confinement (`Landlock` + `seccomp-BPF` on Linux, `Seatbelt` on macOS, Job Objects + process mitigations + optional AppContainer/LPAC on Windows) isolates each worker role.

Sensitive state (tracker passkeys, WebSeeds, LAN TLS private key, API/webhook secrets) is encrypted in the vault wrapped by native OS keystores (Windows DPAPI, Linux Secret Service via D-Bus, macOS Keychain) or an explicit passphrase / systemd `LoadCredential` on headless Unix.

Declarative `diskrete.toml` (`crates/bt-app/src/config.rs`) is secret-free by construction: inline secret keys, URL userinfo/query secrets, and unknown keys/sections are rejected. Secrets are provisioned only via `--*-file` flags, `diskrete-ctl init --webhook-secret <key>=<file>`, `CREDENTIALS_DIRECTORY`, or `Admin`-only write-only `/api/v1/admin/secrets` (stored exclusively under `user:*` while blocking daemon-reserved prefixes).

Optional LAN HTTPS remote access uses a vault-persisted or live-reloaded custom PEM TLS certificate with SHA-256 SPKI fingerprint pinning, optional Dual-QR overlay authorities (`OverlayAuthority`, excluding the active torrent VPN exit IP), Argon2id password hashing, per-IP `/64` rate limiting, strict `Host`/`Origin`/`Sec-Fetch-Site` checks, and six RBAC scopes (`ReadOnly`, `StreamOnly`, `StandardRemote`, `ArrAutomation`, `DesktopUi`, `Admin`). `ReadOnly` and `ArrAutomation` omit host sandbox diagnostics and bound interface identifiers, and `StreamOnly` is restricted to file metadata and RFC 9110 `Range` streaming.

### Filesystem Confinement, Trackers, Lifecycle & Hardlink Clusters

File operations use handle-pinned no-follow confinement (`openat2`/`O_NOFOLLOW` on Unix, reparse-point checks and post-rename path verification on Windows) and reject path traversal, Windows reserved names, BiDi overrides, control characters, and write-mode hardlinks (`nlink > 1`).

Private torrents (`private=1`, BEP 27) disable DHT, PEX, LSD, and global public trackers, purging any non-tracker peers immediately.

Streaming `.torrent` creation (`v1`, BEP 52 `v2`, `hybrid`) enforces `200,000`-file and `128`-glob caps, excludes OS/partial-download artifacts by default, refuses symlinks, and confines source paths to `approved_save_roots` for non-`Admin` scopes.

Batch tracker editing and per-tracker domain policies redact passkeys across all API reads, dry-run previews, batch-edit reports, and debug logs. `GET /api/v1/torrents/{id}/trackers` requires `ReadStatus` (denying `StreamOnly`), and `ManageTrackers` mutations require `DesktopUi` or `Admin`.

Lifecycle automation pairs low-disk-space pause/resume hysteresis and unregistered-tracker grace auto-tagging (never auto-deleting torrent data) with a confined, bounded orphan scanner and two-step sweeper requiring a deterministic SHA-256 `confirmation_token` over the exact scanned candidate set (`move_to_quarantine` default under `.diskrete-quarantine`, `DesktopUi`/`Admin` only; see [ADR 0001](docs/adr/0001-orphan-sweep-confirmation-token.md)).

Cross-OS hardlink cluster safety queries local OS file identity `(device_id, file_id, link_count)` strictly inside `crates/bt-sys/src/fs_identity.rs` (never exposed over BitTorrent wire, tracker, or DHT messages), preserves hardlinks during same-volume relocation, verifies SHA-256 checksums across cross-volume copy fallbacks with rollback, and enforces a fail-closed `409 Conflict` sibling-safe delete guard across both `/api/v1` and `/api/v2` unless an explicit `delete_mode` is supplied (`unlink_torrent_only` vs `DesktopUi`/`Admin`-only `delete_entire_cluster`; see [ADR 0002](docs/adr/0002-cross-os-hardlink-cluster-safety.md)).

### Automation Integrations (`qbt_compat` & Webhooks)

The qBittorrent Web API v2 compatibility adapter (`/api/v2/*`) is disabled by default (`enable_qbt_compat = false`, returning `404`), enforces `ArrAutomation` least privilege, isolates `SID=` cookies from `bt_session=` cookies, validates `Origin`/`Sec-Fetch-Site`/`Referer`, refuses server-side `http(s)://` `.torrent` URL fetches (anti-SSRF), enforces `approved_save_roots` confinement, redacts passkeys in tracker URLs and tracker messages, applies matching per-tracker domain policies on add, and enforces the `409 Conflict` sibling-safe delete guard.

Compartment-routed webhooks (`Jellyfin`, `Emby`, `Plex`, `Ntfy`, `Gotify`, `Apprise`, `GenericJson`) are `Admin`-only (`ModifyHooks`), forbid embedded URL credentials or query secrets, inject secrets solely from encrypted `SecretVault` `user:*` entries into headers, and execute via `bt_net::NetTransport` (`max_redirects = 0`, `64 KiB` response limit) with route-specific SSRF policies (`Compartment` enforces `PublicOnly`; `LanDirect` enforces `PrivateNetworksOnly`).

### Transport, Kill-Switch, Identity Isolation & Assurance Tiers

Network traffic stays pinned inside the active `NetworkCompartment` (`vpn_interface`, `socks5_proxy`, fail-closed `i2p_sam` stub, or explicit `clearnet`). Interface-pinned compartments bind sockets at the kernel level (`SO_BINDTODEVICE`, `IP_BOUND_IF`, `IP_UNICAST_IF`) and verify the bound local interface via `getsockname` and kernel/OS checks before peer, tracker, DNS, HTTP, or uTP traffic flows.

Compartment DNS uses `BoundDoT`, `BoundDoH` (RFC 8484), or compartment-bound UDP/TCP resolvers with zero fallback to OS stub resolvers. Persistent HTTP and DNS connection pools stamp connections with compartment/route epochs and clear stale pooled sockets across kill-switch and route transitions.

Route and interface watchers monitor address, link-state, and `/1` split-tunnel override changes, closing the kill switch fail-closed on compartment loss and tearing down sockets on Windows via `tools/diskrete-wfp-helper` BFE callouts verified against owner SID and target executable path.

Public swarms use per-torrent ephemeral peer IDs, local listen ports, and BEP 10/BEP 24 extension metadata that rotate quietly on network/exit transitions (`forget` teardown without emitting `ST_FIN` or `ST_RESET`), while private (`BEP 27`) swarms strictly preserve private-tracker identity conformance.

Status and diagnostics report an explicit assurance tier alongside compartment readiness:

- `enforced`: Active on Linux inside an isolated network namespace containing only `lo` and the configured VPN interface, or on Windows when `diskrete-wfp-helper` verifies 4/4 persistent App-ID block filters bound to the active VPN interface LUID matching the running engine executable.
- `best_effort`: Host-namespace OS socket binding without firewall/namespace enforcement (for example macOS, Linux without an isolated `netns`, or Windows without confirmed persistent WFP filters) or a SOCKS5 proxy compartment.
- `degraded`: Compartment offline/not ready, active leak or IPv6 exposure detected, or explicit `clearnet` mode.

Passive exit-IP telemetry compares BEP 10 `yourip` and tracker `external ip` observations against non-tunnel local addresses to flag suspected split-tunnel leaks early.

### Offline Release Signing & Reproducible Builds

Official releases support two-stage offline signing via `packaging/scripts/sign_release_offline.mjs` (enforcing owner-only key permissions and rejecting private keys on CLI argv) and two-path deterministic Linux verification via `packaging/scripts/verify_reproducible_linux.sh` (see [docs/RELEASE_SIGNING.md](docs/RELEASE_SIGNING.md)).

---

## Adversary Model & Non-Goals

### In-Scope Adversaries

- Passive ISP and local network observers: Traffic stays confined to the configured `NetworkCompartment` (`vpn_interface`, `socks5_proxy`, or explicit `clearnet`) with compartment-bound DNS and no silent fallback to OS sockets or OS DNS resolvers.
- Malicious peers and hostile trackers: Peers and trackers are treated as untrusted inputs; parsers enforce bounded allocations and frame sizes, SSRF/redirect guards block private and internal IP ranges, and BEP 27 prevents cross-network peer leaks.
- Hostile `.torrent`, magnet, and RSS payloads: Ingested metadata and feeds are validated against path traversal, symlink/junction/UNC escapes, hardlink writes, XML entity bombs, and parser DoS.
- Adjacent LAN attackers (opt-in LAN HTTPS remote): Unauthenticated LAN probing is defended by Argon2id, per-IP rate limiting, strict `Host`/`Origin` validation, SPKI pinning, and RBAC scopes.
- Other local OS users: On multi-user hosts, local IPC sockets, state directories, databases, and keyfiles enforce owner-only permissions.

### Non-Goals & Current Boundaries

- Same-user malware or compromised local account: Untrusted code running under the same OS user UID/SID as `diskreted` or `diskrete-desktop` can inspect process memory, local files, or IPC sockets.
- Global passive adversaries and timing correlation: Diskrete does not pad bulk BitTorrent traffic against global traffic analysis or cross-session timing correlation across VPN exits.
- Compromised VPN provider or server-side VPN issues: Diskrete cannot defend against a malicious VPN provider, shared-NAT port-shadow attacks, or misconfigured provider port forwarding.
- Host-namespace kernel leaks (`vpn_interface` mode): Unprivileged socket binding (`SO_BINDTODEVICE`, `IP_BOUND_IF`, `IP_UNICAST_IF`) cannot suppress OS-level ARP replies or kernel RST responses on physical NICs without network-namespace isolation (`ip netns` on Linux) or host firewall App-ID filtering (`tools/diskrete-wfp-helper` on Windows). Un-firewalled host namespaces and macOS stay capped at `best_effort`.
- Passive exit-IP hints: BEP 10 `yourip` fields and tracker `external ip` values come from untrusted peers and trackers and can be spoofed, omitted, or NAT-stale. Diskrete treats them strictly as passive leak-warning telemetry alongside OS interface/route verification, never as cryptographic proof of tunnel anonymity.
- I2P SAMv3 (`0.3.x`): `i2p_sam` is not implemented in `0.3.x`. It operates strictly as a fail-closed stub that rejects all connections rather than leaking to clearnet.
- MSE/PE confidentiality: BitTorrent MSE/PE uses an unauthenticated 768-bit DH group and RC4; it is legacy signature obfuscation only, never cryptographic confidentiality. Confidentiality comes from the underlying VPN/tunnel compartment.
- OS code-signing as an update trust anchor: Authenticode and Apple Developer ID signatures are distribution mechanisms, not Diskrete's update trust anchor; release manifest authenticity relies on Ed25519 + SHA-256 verification.
