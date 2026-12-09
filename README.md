# Diskrete

Diskrete is a BitTorrent client written in Rust. It ships a Tauri v2 desktop app, a headless daemon (`diskreted`), a CLI (`diskrete-ctl`), and an opt-in LAN HTTPS web interface and Phone Remote PWA, built around fail-closed network compartments, compartment-bound DNS, and confined file I/O.

---

## Network Isolation

Diskrete pins peer connections, tracker announces, DNS queries, WebSeeds, RSS fetches, webhook deliveries, and release update checks to the active `NetworkCompartment` (`vpn_interface`, `socks5_proxy`, or explicit `clearnet`). If a VPN interface or proxy route drops, sockets tear down instead of silently falling back to clearnet. `i2p_sam` is a fail-closed placeholder in `0.3.x` and refuses all connections.

Hostname resolution uses compartment-bound DNS (`interface_dns_only`, `proxy_remote_only`, `bound_doh`, or `bound_dot`) with no fallback to OS stub resolvers. Workspace `clippy.toml` lints forbid `std::net` and `tokio::net` sockets and DNS lookups outside `crates/bt-net/`.

The desktop app includes a built-in leak self-test and reports explicit compartment assurance tiers (`enforced`, `best_effort`, `degraded`). On Linux, `enforced` applies inside an isolated `ip netns` containing only `lo` and the VPN interface; on Windows, `tools/diskrete-wfp-helper` installs persistent WFP App-ID block filters tied to the active VPN LUID and engine executable.

Startup makes zero telemetry, analytics, or update requests. Control between `diskrete-desktop`, `diskrete-ctl`, and `diskreted` uses owner-only local IPC (`0600` Unix domain sockets or owner-ACL Windows Named Pipes) with no localhost TCP ports open by default.

---

## Protocol & Private Trackers

- Supports BitTorrent v1, v2 (BEP 52 Merkle trees), and hybrid swarms over TCP, uTP (BEP 29 LEDBAT), and MSE/PE stream obfuscation. MSE/PE is legacy signature obfuscation only; confidentiality comes from the VPN or proxy tunnel.
- Enforces BEP 27 `private=1` lockdown: disables DHT, PEX, LSD, and global public trackers, and cancels in-flight DHT lookups immediately.
- Announces as `-DK0300-` / `Diskrete/0.3.0` on standard and private swarms, with an opt-in Stealth Mode for public swarms that strips `User-Agent` and randomizes public metadata. Details and mock transcripts are in [docs/PRIVATE_TRACKER_CONFORMANCE_REPORT.md](docs/PRIVATE_TRACKER_CONFORMANCE_REPORT.md).

---

## Storage, Lifecycle & Updates

File operations use handle-pinned no-follow confinement to block path traversal, symlink or NTFS reparse-point escapes, and write-mode hardlinks (`nlink > 1`). Downloads receive URL-free OS origin markers (Windows Mark-of-the-Web `ZoneId=3` and macOS quarantine) and pass through a filename safety classifier.

Lifecycle automation provides free-space low-watermark pause/resume hysteresis and unregistered-tracker quarantine grace auto-tagging without auto-deleting torrent data. Orphan cleanup runs as a confined dry-run scan followed by a two-step sweep bound to a deterministic SHA-256 confirmation token (`move_to_quarantine` by default; see [ADR 0001](docs/adr/0001-orphan-sweep-confirmation-token.md)).

Hardlink cluster safety (`diskrete-ctl cluster {inspect, relocate}`) tracks local OS file identities to preserve hardlinks on same-volume moves, stream SHA-256-verified copies on cross-volume moves, and enforce a fail-closed `409 Conflict` sibling-safe delete guard (`unlink_torrent_only` vs `DesktopUi`/`Admin`-only `delete_entire_cluster`; see [ADR 0002](docs/adr/0002-cross-os-hardlink-cluster-safety.md)).

The verified release updater (`[updates]` in `diskrete.toml`) defaults to `auto_check_enabled = false`. When enabled from desktop Settings or the control API (configurable from `6` to `168` hours, or triggered manually), it fetches `release-manifest.json`, its detached `.sig`, and matching release artifacts strictly over HTTPS through the active network compartment with zero telemetry headers. Signatures are verified with Ed25519 against the compile-time pinned root key (`DISKRETE_PINNED_RELEASE_PUBKEY_HEX`) alongside SHA-256 digests and persisted monotonic `min_seq` anti-rollback checks. Verified installers stream into `<state_dir>/updates/<version>/` without auto-executing, package-managed installs (Flatpak, Snap, Homebrew, Nix, Windows Store, and system packages) show update hints instead of standalone downloads, and `DesktopUi` tokens are locked out of changing `manifest_url` (`Admin`-only). Offline or manual CLI verification uses `diskrete-ctl check-release`.

---

## Daemon, Automation & Remote Access

- Run `diskreted` and `diskrete-ctl` headless on servers or containers using [`packaging/systemd/diskreted.service`](packaging/systemd/diskreted.service) and the distroless [`packaging/docker/Dockerfile.diskreted`](packaging/docker/Dockerfile.diskreted).
- Configure instances declaratively with secret-free `diskrete.toml` and `diskrete-ctl init` (`--webhook-secret <key>=<file>`, `CREDENTIALS_DIRECTORY`, or the write-only `Admin` vault API), live custom PEM TLS reload, and Dual-QR `OverlayAuthority` pairing.
- Organize swarms with categories, tags, Auto-TMM, atomic watch folders, XXE-safe RSS auto-download rules, persisted weekly bandwidth schedules, argv-only no-shell external hooks, and compartment-routed webhooks (`Jellyfin`, `Emby`, `Plex`, `Ntfy`, `Gotify`, `Apprise`, `GenericJson`).
- Enable the opt-in qBittorrent Web API v2 adapter (`enable_qbt_compat = false` by default) for Sonarr, Radarr, Lidarr, Readarr, Prowlarr, `cross-seed`, and `autobrr` under the `ArrAutomation` scope, with upload-only `.torrent` intake (anti-SSRF), isolated `SID=` cookies, per-tracker domain policy auto-application, passkey redaction, and sibling-safe delete guards.
- Create streaming `v1`, BEP 52 `v2`, and `hybrid` `.torrent` files via `diskrete-ctl publish`, the REST API, or the UI modal (with OS/partial-artifact exclusions and symlink refusal), and manage batch tracker/passkey edits with redacted dry-run previews and per-tracker domain policies.
- Serve the opt-in LAN HTTPS web UI and Phone Remote PWA using a vault-persisted or live-reloaded ECDSA P-256 certificate (stable SHA-256 SPKI pin), one-time QR pairing, Argon2id auth, six RBAC scopes (`ReadOnly`, `StreamOnly`, `StandardRemote`, `ArrAutomation`, `DesktopUi`, `Admin`), and RFC 9110 HTTP `Range` streaming directly from verified swarm pieces.

---

## Scale

Measured on `v0.3.0` (`--release`) on WSL2 Linux at 10,000 seeding torrents:

- `158.74 MiB` engine RSS (`25.19 MiB` at 1,000 seeds, `136` open FDs, `0.0093%` idle CPU)
- `164.91 MiB` RSS and `0.0199%` idle CPU with `bt-api` active (`http_get_p99 = 4.88 ms`, `delta_sync_p99 = 0.063 ms`)
- `16.00 MiB` write-cache burst cap, `Arc` copy-on-write storage layouts, and chunked WebSocket delta sync

Full measurements and native Windows numbers are in [docs/benchmarks/v0.3-scale-report.md](docs/benchmarks/v0.3-scale-report.md).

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

Diskrete wraps its encrypted vault key automatically using native OS keystores: Windows DPAPI, macOS Keychain, and Linux Secret Service (pure-Rust D-Bus). On headless Linux or macOS setups without a desktop keyring daemon, supply a passphrase file via `--vault-passphrase-file <path>` (`DISKRETE_VAULT_PASSPHRASE_FILE`) or systemd `LoadCredential=diskrete_vault_passphrase:...` (configured in [`packaging/systemd/diskreted.service`](packaging/systemd/diskreted.service)), or set `DISKRETE_ALLOW_UNPROTECTED_VAULT=1` explicitly for disposable local test setups.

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

## Docs & License

- [Security Policy](SECURITY.md): threat model, compartment boundaries, and vulnerability reporting.
- [Release Signing & Reproducibility](docs/RELEASE_SIGNING.md): offline Ed25519 signing ceremony, two-path Linux reproducibility check, and `diskrete-ctl check-release`.
- [Contributing](CONTRIBUTING.md) and [Contracts](CONTRACTS.md): code comment standards, commit/PR conventions, and workspace API contracts.
- [Changelog](CHANGELOG.md): release notes.
- [License](LICENSE): Mozilla Public License Version 2.0 (`MPL-2.0`). Third-party Rust dependencies are restricted to the allowlist in [`deny.toml`](deny.toml).
