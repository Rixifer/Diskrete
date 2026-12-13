# Diskrete

Diskrete is a fast, easy-to-use BitTorrent client that protects your privacy by default without getting in your way. Pick your VPN or proxy once, and Diskrete keeps your downloads, trackers, and DNS traffic locked to it automatically. If your VPN drops, transfers stop instead of falling back to your regular connection.

It is actively tested for everyday desktop use on Windows and headless server deployments on Linux (with experimental preview desktop builds for Linux), while still giving power users, private-tracker members, and homelab runners the automation, compatibility, and fine-grained controls they expect.

## Platform Support

| Target | Status | Notes |
| --- | --- | --- |
| Windows Desktop (`.exe` installer) | Supported | Tested live on Windows and in CI (unsigned; click **More info** -> **Run anyway** on SmartScreen). |
| Linux Headless / Server (`diskreted`, `diskrete-ctl`, Docker, `systemd`) | Supported | Verified in Linux CI with `ip netns` zero-leak proof, Miri checks, and reproducible builds. |
| Linux Desktop (`.deb`, `.rpm`, `.AppImage`) | Experimental preview | Packages smoke-tested in CI; desktop GUI not yet verified across distros and Wayland setups. |
| macOS | Paused | Temporarily unsupported until dedicated Mac hardware is available for proper testing and signing. |

Download installers and server bundles from [GitHub Releases](https://github.com/Rixifer/Diskrete/releases). See the [Code signing policy](#code-signing-policy) below for signing and verification details.

---

## Safe and Simple by Default

- **Automatic VPN and proxy leak protection:** Bind Diskrete to your VPN interface or SOCKS5 proxy once. Peer traffic, tracker announces, DNS lookups, RSS feeds, webhooks, and update checks all stay inside that route and pause immediately if it drops. A built-in leak self-test lets you verify your setup right from the app. Clearnet mode is available if you choose it explicitly.
- **No tracking or surprise background traffic:** Diskrete sends zero telemetry or analytics, never checks for updates unless you turn updates on, and opens no local network ports by default.
- **Safe downloads and file handling:** Blocks path traversal, symlink escapes, and sketchy double-extension filenames, and applies standard Windows Mark-of-the-Web (`ZoneId=3`) download markers without recording source URLs.
- **Desktop app with tray and streaming:** Native desktop app (`diskrete-desktop`) with system tray controls, magnet and `.torrent` file associations, a clean settings UI, and built-in sequential playback so you can watch or listen while files finish.
- **Opt-in verified updates:** Update checks start turned off (`auto_check_enabled = false`). When enabled (configurable from `6` to `168` hours, or run manually), Diskrete fetches signed releases over HTTPS through your active VPN or proxy, verifies the Ed25519 signature (`DISKRETE_PINNED_RELEASE_PUBKEY_HEX`), SHA-256 digest, and anti-rollback sequence number, and saves the verified installer under `<state_dir>/updates/<version>/`. Standalone Windows (`.exe`) and Linux AppImage installs can stage verified updates and apply them in place with one click (**Update and restart** / **Restart to update**), while package-managed installs (Flatpak, Snap, Homebrew, Nix, Windows Store, and system packages) show the right update command instead.

---

## Built for Power Users, Private Trackers, and Homelabs

- **Private-tracker ready:** Supports BitTorrent v1, v2 (BEP 52 Merkle trees), and hybrid swarms over TCP and uTP (BEP 29 LEDBAT), plus MSE/PE stream obfuscation (note: MSE/PE only obfuscates signatures; encryption comes from your VPN or proxy). Strictly enforces `private=1` (BEP 27) by disabling DHT, PEX, LSD, and public trackers and cancelling in-flight DHT lookups. Announces cleanly as `-DK0400-` / `Diskrete/0.4.0`, with an optional Stealth Mode for public swarms. Details and mock transcripts are in [docs/PRIVATE_TRACKER_CONFORMANCE_REPORT.md](docs/PRIVATE_TRACKER_CONFORMANCE_REPORT.md).
- **Works with `*arr`, `cross-seed`, and `autobrr`:** Opt-in qBittorrent Web API v2 adapter (`enable_qbt_compat = false` by default) for Sonarr, Radarr, Lidarr, Readarr, Prowlarr, `cross-seed`, and `autobrr` under the `ArrAutomation` scope, with upload-only `.torrent` intake, isolated `SID=` cookies, per-tracker domain policies, passkey redaction, and sibling-safe delete guards.
- **Hardlink-safe file management:** Tracks OS file identities (`diskrete-ctl cluster {inspect, relocate}`) to preserve hardlinks when moving torrents on the same volume, stream SHA-256-verified copies across volumes, and warn before deleting files still shared by cross-seeded siblings (`409 Conflict` sibling-safe delete guard with `unlink_torrent_only` vs `DesktopUi`/`Admin`-only `delete_entire_cluster`; see [ADR 0002](docs/adr/0002-cross-os-hardlink-cluster-safety.md)).
- **Lifecycle rules and safe orphan cleanup:** Auto-pause when free disk space drops below a low watermark (with resume hysteresis), auto-tag torrents whose trackers return unregistered errors without auto-deleting data, and run dry-run orphan scans before two-step sweeps bound to a deterministic SHA-256 confirmation token (`move_to_quarantine` by default; see [ADR 0001](docs/adr/0001-orphan-sweep-confirmation-token.md)).
- **Automation, torrent creation, and webhooks:** Categories, tags, Auto-TMM, atomic watch folders, XXE-safe RSS auto-download rules, weekly speed schedules, argv-only no-shell external hooks, streaming `v1`/`v2`/`hybrid` `.torrent` creation (`diskrete-ctl publish`, API, or UI), batch tracker/passkey editing with redacted dry-run previews, and compartment-routed webhooks (`Jellyfin`, `Emby`, `Plex`, `Ntfy`, `Gotify`, `Apprise`, `GenericJson`).
- **Headless daemon, Docker, and remote control:** Run `diskreted` and `diskrete-ctl` headless with the hardened [`systemd` unit](packaging/systemd/diskreted.service), distroless [`Dockerfile.diskreted`](packaging/docker/Dockerfile.diskreted), and secret-free `diskrete.toml` + `diskrete-ctl init` (`--webhook-secret`, `CREDENTIALS_DIRECTORY`, or write-only `Admin` vault API). Optionally enable the LAN HTTPS web UI and Phone Remote PWA with live-reloaded ECDSA P-256 TLS, Dual-QR / one-time QR pairing, Argon2id auth, six RBAC scopes (`ReadOnly`, `StreamOnly`, `StandardRemote`, `ArrAutomation`, `DesktopUi`, `Admin`), and HTTP `Range` media streaming.
- **Light on resources at scale:** Measured on `v0.3.0` (`--release`) on WSL2 Linux at 10,000 seeding torrents: `158.74 MiB` engine RSS (`25.19 MiB` at 1,000 seeds, `136` open FDs, `0.0093%` idle CPU), `164.91 MiB` RSS and `0.0199%` idle CPU with `bt-api` active (`http_get_p99 = 4.88 ms`, `delta_sync_p99 = 0.063 ms`), and a `16.00 MiB` write-cache burst cap. Full Linux and Windows numbers are in [docs/benchmarks/v0.3-scale-report.md](docs/benchmarks/v0.3-scale-report.md).

---

## Security Architecture at a Glance

- **Compartment-bound networking and DNS:** Supports `vpn_interface`, `socks5_proxy`, or explicit `clearnet`, with compartment-bound DNS (`interface_dns_only`, `proxy_remote_only`, `bound_doh`, or `bound_dot`) and no fallback to OS stub resolvers. Workspace `clippy.toml` lints forbid `std::net` and `tokio::net` sockets and DNS lookups outside `crates/bt-net/`. `i2p_sam` is a fail-closed placeholder in `0.3.x`.
- **Privilege-separated workers and local IPC:** `diskrete-desktop` and `diskrete-ctl` talk to `diskreted` over owner-only local IPC (`0600` Unix domain sockets or owner-ACL Windows Named Pipes). The WebView host holds no torrent or tracker sockets.
- **OS enforcement tiers:** Reports `enforced`, `best_effort`, or `degraded`. On Linux, `enforced` runs inside an isolated `ip netns` containing only `lo` and the VPN interface; on Windows, `tools/diskrete-wfp-helper` installs persistent WFP App-ID block filters tied to the active VPN LUID and engine executable.
- **Handle-pinned filesystem confinement:** File I/O refuses write-mode hardlinks (`nlink > 1`) and symlink or NTFS reparse-point escapes.
- **Manual release checks:** Offline or scripted verification runs through `diskrete-ctl check-release`, and `DesktopUi` tokens cannot change custom `manifest_url` settings (`Admin`-only).

---

## Building from Source

### Prerequisites

- Rust `1.100+` (Edition 2024; pinned in [`rust-toolchain.toml`](rust-toolchain.toml))
- Node.js `22+` and `pnpm` `10+` (for `ui/`)
- Platform Tauri v2 system libraries when building `diskrete-desktop`

### Desktop App

```bash
pnpm --dir ui install --frozen-lockfile
pnpm --dir ui check

# Build the Tauri v2 desktop application
cargo build --manifest-path src-tauri/Cargo.toml --features tauri/custom-protocol
```

### Headless Daemon & CLI

```bash
# Build diskreted and diskrete-ctl
cargo build --release -p bt-app --bins

# Start diskreted bound to a WireGuard VPN interface (example)
./target/release/diskreted \
  --compartment-mode vpn_interface \
  --vpn-interface wg0 \
  --dns-policy interface_dns_only

# Inspect status over owner-only Local IPC
./target/release/diskrete-ctl status
```

Diskrete wraps its encrypted vault key automatically using native OS keystores on supported desktop platforms: Windows DPAPI and Linux Secret Service (pure-Rust D-Bus). On headless Linux setups without a desktop keyring daemon, supply a passphrase file via `--vault-passphrase-file <path>` (`DISKRETE_VAULT_PASSPHRASE_FILE`) or systemd `LoadCredential=diskrete_vault_passphrase:...` (configured in [`packaging/systemd/diskreted.service`](packaging/systemd/diskreted.service)), or set `DISKRETE_ALLOW_UNPROTECTED_VAULT=1` explicitly for disposable local test setups.

---

## Repository Layout

- `crates/bt-bencode`: Iterative flat-token Bencode parser and canonical encoder.
- `crates/bt-metainfo`: v1/v2/hybrid `.torrent` parser, BEP 52 Merkle validation, magnet URIs, and path sanitization.
- `crates/bt-sys`: Isolated OS primitives (interface binding, route watchers, native DPAPI / Linux Secret Service / macOS Keychain keystores, process sandboxing via Landlock + `seccomp-bpf` / Windows AppContainer & Restricted Token / macOS Seatbelt, WFP helper IPC probe, handle-pinned filesystem operations, local file-identity queries, owner-only IPC).
- `crates/bt-net`: Network compartments, pooled HTTP/TLS client, SOCKS5 transport, DoH/DoT resolvers, pinned TLS, and fail-closed `i2p_sam` stub.
- `crates/bt-utp`: Clean-room uTP (BEP 29) and LEDBAT congestion control.
- `crates/bt-wire`: Peer wire protocol, BEP 10 extensions, IP blocklist, and MSE/PE stream obfuscation.
- `crates/bt-dht`: Kademlia DHT (BEP 5, 42, 44, 51).
- `crates/bt-tracker`: HTTP(S) and UDP (BEP 15, 41) tracker client with SSRF and IDNA guards.
- `crates/bt-disk`: Pooled disk cache, vectored I/O, hash verification, link-preserving cluster moves, and confined storage moves.
- `crates/bt-core`: Sharded swarm engine, piece picker, rate limiter, streaming, lifecycle/orphan scanner, cluster index, RSS/watch automation, and file scanner.
- `crates/bt-state`: Encrypted secret vault, SQLite WAL state store, and log redaction.
- `crates/bt-api`: REST API, opt-in `/api/v2/*` qBittorrent adapter, chunked WebSocket delta sync, RBAC auth, and HTTP `Range` streaming.
- `crates/bt-sim`: Deterministic simulation clock, network router, and fault-injection test harness.
- `crates/bt-app`: `diskreted` daemon, `diskrete-ctl` CLI, desktop bridge, opt-in verified release updater, and manual signed release verifier.
- `src-tauri/`: Tauri v2 desktop shell (`diskrete-desktop`, `org.diskrete.desktop`), running in supervised `DesktopUi`-scoped local IPC mode with privilege-split `diskreted` worker roles (`--role supervisor | engine | parser-worker | exec-launcher`) so the WebView host holds no torrent or tracker sockets.
- `ui/`: React + TypeScript web UI and Phone Remote PWA (`diskrete-ui`).
- `tools/diskrete-wfp-helper/`: Standalone Windows Filtering Platform helper providing persistent block-all and dynamic VPN-LUID permit rules over an owner/admin DACL Named Pipe.
- `packaging/`: Hardened `systemd` unit (`diskreted.service`), distroless `Dockerfile.diskreted`, Flathub manifest (`packaging/flathub/org.diskrete.Desktop.{yml,metainfo.xml,desktop}`), SPDX 2.3 SBOM generator, two-path Linux reproducible build verifier (`verify_reproducible_linux.sh`), and offline Ed25519 release signing (`sign_release_offline.mjs`).
- `fuzz/`: 17 `cargo-fuzz` targets covering parsers, protocol frames, and network inputs.

---

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo deny check
cargo doc --workspace --no-deps
cargo test --workspace --no-fail-fast
pnpm --dir ui check
```

Two symlink-confinement tests in `bt-disk` require Developer Mode or an elevated shell on Windows to create OS symlinks.

To generate reproducible private-tracker conformance transcripts:

```bash
cargo run -p bt-tracker --example private_tracker_report
```

---

## Code signing policy

Diskrete currently ships **unsigned** Windows binaries while cryptographic release integrity is provided through detached Ed25519 manifest signatures, `SHA256SUMS`, and GitHub build provenance attestations. We plan to add Windows Authenticode signing via [Microsoft Azure Artifact Signing](https://learn.microsoft.com/azure/artifact-signing/overview) (formerly Azure Trusted Signing) for upcoming releases.

### Scope & Provenance

- Windows release binaries (`diskrete-desktop.exe`, `diskreted.exe`, `diskrete-ctl.exe`, `diskrete-wfp-helper.exe`) and the Windows Inno Setup installer are built automatically from public source code in GitHub Actions (`Reproducible Release`) and require maintainer review before publication.
- Until Windows Authenticode signing is enabled, Windows SmartScreen may warn on first launch (**More info** -> **Run anyway**).
- Every release is published with `SHA256SUMS`, detached Ed25519 signatures over `release-manifest.json`, and GitHub build provenance attestations (see [docs/RELEASE_SIGNING.md](docs/RELEASE_SIGNING.md)). Diskrete's opt-in updater and `diskrete-ctl check-release` always anchor trust to the pinned Ed25519 key and SHA-256 digests.

### Privacy Policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. Diskrete includes no telemetry, analytics, or third-party tracking services; network traffic occurs only for user-configured BitTorrent transfers, trackers, optional RSS/webhooks, or opt-in release update checks.

---

## Docs & License

- [Security Policy](SECURITY.md): threat model, compartment boundaries, and vulnerability reporting.
- [Release Signing & Reproducibility](docs/RELEASE_SIGNING.md): offline Ed25519 signing ceremony, two-path Linux reproducibility check, and `diskrete-ctl check-release`.
- [Contributing](CONTRIBUTING.md) and [Contracts](CONTRACTS.md): code comment standards, commit/PR conventions, and workspace API contracts.
- [Changelog](CHANGELOG.md): release notes.
- [License](LICENSE): Mozilla Public License Version 2.0 (`MPL-2.0`). Third-party Rust dependencies are restricted to the allowlist in [`deny.toml`](deny.toml).
