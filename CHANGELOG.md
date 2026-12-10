# Changelog

Notable changes to Diskrete are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.2] - 2026-12-10

### Startup & Shutdown Performance

- Cached OS native root certificates once per process in `crates/bt-net/src/tls.rs` (`StrictTlsConfig::system_roots`).
- Overlapped `parser-worker` warmup, `exec-launcher` warmup, and optional Windows WFP status probing with `SessionSupervisor::start` in `crates/bt-app/src/daemon/mod.rs` while keeping sandbox and torrent-restore ordering guarantees intact.
- Added progressive `startup_poll_delay`, interrupted supervisor health polling immediately on shutdown via `tokio::select!`, aborted control-plane tasks concurrently, and joined session supervisor tasks under a shared `100 ms` timeout.
- Overlapped Tauri WebView creation with backend initialization in `src-tauri/src/main.rs` (after a fast single-instance lock pre-check) and hid the main window immediately on close or Quit before graceful daemon teardown.

### Synchronized 1 Hz UI Telemetry

- Updated `ui/src/state/useTorrentSync.ts` to coalesce pure numeric torrent telemetry updates (`PROGRESS`, `ETA`, `SPEED`, `left`, `SESSION TRANSFERRED`, `PEERS`, `Pieces`, table cells, and topbar counts) onto one shared `1,000 ms` render tick while flushing user actions and structural lifecycle changes immediately.
- Applied `font-variant-numeric: tabular-nums` to `.kv-val` inspector readouts so live counters align without horizontal jitter.

### Windows Installer & Protocol Identity

- Switched the Windows installer from NSIS to Inno Setup 6 (`packaging/windows/diskrete.iss`) with `WizardStyle=modern dynamic` light/dark styling, high-DPI icon-only PNG branding, `.torrent` and `magnet:` associations, WebView2 check, graceful daemon shutdown before upgrade or uninstall, and non-blocking post-install launch.
- Updated `0.3.2` protocol identity strings (`-DK0302-`, `Diskrete/0.3.2`, `"Diskrete 0.3.2"`).

## [0.3.1] - 2026-12-10

### Transfer Engine & Rate Smoothing

- Improved clearnet download throughput, faster swarm peer discovery and tracker ramp-up, and stall recovery across active swarms.
- Smoothed live download/upload rate and ETA readouts to 1 Hz updates to eliminate erratic UI jumps.

### Desktop UI, WebSocket & Accessibility

- Fixed an RFC 6455 `WS_GUID` typo in `crates/bt-api/src/ws.rs` that broke `/api/v1/ws` browser handshakes, and covered it with the RFC 6455 known-answer test vector.
- Fixed the `<dialog>` backdrop-click lifecycle race in `ModalDialog`, early `Escape` key dismissal in `CommandPalette`, responsive table/mobile column clipping, wrapped chip separators, update metadata alignment, and Migration Wizard header spacing.
- Improved Daylight theme contrast across alert banners, status pills, and badges.
- Added full mock-API (`pnpm --dir ui audit:ui`) and live-daemon (`pnpm --dir ui audit:live`) Playwright QA suites.

### Installers & Release Packaging

- Branded the Windows NSIS installer with the Diskrete `.ico` and custom 24-bit header and sidebar artwork, and configured `updater.rs` to prefer `.exe` over `.msi` on Windows.
- Streamlined release downloads to one installer each for Windows (`.exe`) and macOS (`.dmg`), plus Linux desktop packages (`.AppImage`, `.deb`, `.rpm`) and headless server archives (`.tar.gz` including the `systemd` unit).
- Generated structured release notes with a direct download table, SHA-256 verification commands, and SmartScreen/Gatekeeper first-run guidance (`packaging/scripts/generate_release_notes.mjs`).
- Updated `0.3.1` protocol identity strings (`-DK0301-`, `Diskrete/0.3.1`, `"Diskrete 0.3.1"`).

## [0.3.0] - 2026-12-09

Initial public release of Diskrete (`diskreted`, `diskrete-ctl`, `diskrete-desktop`, and `diskrete-ui`) under `MPL-2.0`.

### Core & Protocol

- Implemented BitTorrent v1, v2 (BEP 52 Merkle trees), and hybrid swarm support over TCP, uTP (BEP 29 LEDBAT), and MSE/PE stream obfuscation (CSPRNG padding, zeroized/redacted `DhKeyPair`, and non-downgrade tracking).
- Implemented Kademlia DHT (`BEP 5`, `42`, `44`, `51` including `announce_peer`) with an independent OS-CSPRNG node ID.
- Enforced strict BEP 27 `private=1` lockdown disabling DHT, PEX, LSD, and global public trackers, and cancelling in-flight DHT lookups immediately.
- Unified protocol identity strings for `0.3.0`: `-DK0300-` (`DISKRETE_PEER_ID_PREFIX`), `Diskrete/0.3.0` (`DISKRETE_USER_AGENT` and `.torrent` `created by`), `"Diskrete 0.3.0"` (BEP 10 `v`), and `DK03` (DHT KRPC `v`), with opt-in Stealth Mode on public swarms and conformance transcripts in [`docs/PRIVATE_TRACKER_CONFORMANCE_REPORT.md`](docs/PRIVATE_TRACKER_CONFORMANCE_REPORT.md).

### Network Isolation & Security

- Added fail-closed `vpn_interface` and `socks5_proxy` network compartments alongside explicit `clearnet` mode and a fail-closed `i2p_sam` placeholder stub.
- Verified kernel socket interface bindings (`SO_BINDTODEVICE`, `IP_BOUND_IF`, `IP_UNICAST_IF`), compartment-bound DNS (`interface_dns_only`, `proxy_remote_only`, `bound_doh`, `bound_dot`), OS route-change watchers, and 4/4 persistent Windows WFP BFE App-ID filters via `tools/diskrete-wfp-helper`.
- Added explicit assurance tiers (`enforced`, `best_effort`, `degraded`), passive exit-IP leak warnings, TLS session resumption disablement, route-epoch connection pool isolation, and quiet public-swarm identity rotation across exit transitions.
- Isolated OS FFI to `crates/bt-sys` with `#![forbid(unsafe_code)]` across the other 13 workspace crates and `src-tauri`, and banned `std::net` / `tokio::net` outside `crates/bt-net/` via `clippy.toml`.
- Added privilege-split `diskreted` worker roles (`supervisor`, `engine`, `parser-worker`, `exec-launcher`) with Landlock + `seccomp-bpf` (Linux), Seatbelt (macOS), and Job Objects / optional AppContainer (Windows), owner-only local IPC, native OS keystore vault wrapping (DPAPI, Keychain, Linux Secret Service), and zero phone-home on startup.

### Opt-In Verified Updater

- Added the `[updates]` section in `diskrete.toml` (`auto_check_enabled = false` by default, configurable check intervals of `6` to `168` hours), backed by `/api/v1/system/updates`, `/api/v1/system/updates/config`, `/api/v1/system/updates/check`, and `/api/v1/system/updates/download`, plus the desktop `UpdatesSettingsSection` UI.
- Routed manifest, `.sig`, and artifact fetches strictly over HTTPS through `bt_net::NetTransport` with SSRF/IDNA/redirect checks and zero telemetry headers.
- Enforced strict Ed25519 signature verification against the compile-time pinned root key (`DISKRETE_PINNED_RELEASE_PUBKEY_HEX`), SemVer 2.0.0 anti-downgrade, `expires_at` checks, and persisted monotonic `min_seq` anti-rollback in SQLite `app_meta`.
- Streamed artifacts into owner-only `<state_dir>/updates/<version>/` (`256 MiB` limit) with incremental SHA-256 verification, unlinking `.part` files on mismatch and never auto-executing installers.
- Added package-manager install detection (Flatpak, Snap, Homebrew, Nix, Windows Store, system packages), confined desktop folder reveal for verified installers, and `Admin`-only restriction on modifying `manifest_url` (`DesktopUi` receives `403`).

### Automation, Integrations & Remote Access

- Added the opt-in qBittorrent Web API v2 compatibility adapter (`/api/v2/*`, `enable_qbt_compat = false` by default) under the `ArrAutomation` RBAC scope for Sonarr, Radarr, Lidarr, Readarr, Prowlarr, `cross-seed`, and `autobrr`, with isolated `SID=` cookies, `Origin`/`Sec-Fetch-Site`/`Referer` validation, upload-only `.torrent` intake, `approved_save_roots` confinement, passkey redaction, per-tracker domain policy auto-application, and sibling-safe delete guards.
- Added compartment-routed webhooks (`Jellyfin`, `Emby`, `Plex`, `Ntfy`, `Gotify`, `Apprise`, `GenericJson`) via `bt_net::NetTransport` (`max_redirects = 0`, `64 KiB` cap) with header-only `SecretVault` `user:*` secrets and route-specific SSRF policies (`Compartment` vs `LanDirect`).
- Added secret-free declarative `diskrete.toml` loading, `diskrete-ctl init` provisioning (`--webhook-secret <key>=<file>`, `CREDENTIALS_DIRECTORY`, and write-only `Admin` `/api/v1/admin/secrets`), live custom PEM TLS certificate reload, and Dual-QR `OverlayAuthority` pairing.
- Added the opt-in LAN HTTPS web UI and Phone Remote PWA with Argon2id auth, six RBAC scopes (`ReadOnly`, `StreamOnly`, `StandardRemote`, `ArrAutomation`, `DesktopUi`, `Admin`), and RFC 9110 HTTP `Range` streaming from verified pieces.
- Added a zero-rehash qBittorrent/Transmission migration wizard, streaming `v1`/`v2`/`hybrid` `.torrent` creation (`diskrete-ctl publish`, REST API, and UI modal with `200,000`-file / `128`-glob caps and symlink refusal), batch tracker/passkey editing with redacted dry-run previews, per-tracker domain policies, categories, tags, Auto-TMM, atomic watch folders, XXE-safe RSS rules, weekly bandwidth schedules, command palette, tray presets, and redacted diagnostics bundles.

### Storage, Lifecycle & Hardlink Clusters

- Enforced handle-pinned no-follow file confinement, URL-free MOTW / macOS quarantine origin markers, `nlink > 1` write rejection, and unified filename safety classification.
- Added free-space low-watermark pause/resume hysteresis (`[lifecycle]` config, API, `diskrete-ctl lifecycle`, and UI editor) and unregistered-tracker grace auto-tagging.
- Added a confined dry-run orphan scanner and two-step sweeper (`POST /api/v1/automation/orphans/{scan,sweep}`) bound to a deterministic SHA-256 `confirmation_token` (`move_to_quarantine` default under `.diskrete-quarantine`; see [ADR 0001](docs/adr/0001-orphan-sweep-confirmation-token.md)).
- Added isolated OS file-identity queries (`crates/bt-sys/src/fs_identity.rs`), connected-component cluster indexing (`bt_core::cluster`), `diskrete-ctl cluster {inspect, relocate}` with same-volume link preservation and cross-volume SHA-256-verified copy/rollback, and the fail-closed `409 Conflict` sibling-safe delete guard across `/api/v1` and `/api/v2` ([ADR 0002](docs/adr/0002-cross-os-hardlink-cluster-safety.md)).

### Packaging, Reproducibility & Scale

- Added [`packaging/systemd/diskreted.service`](packaging/systemd/diskreted.service), distroless [`packaging/docker/Dockerfile.diskreted`](packaging/docker/Dockerfile.diskreted), Flathub packaging (`packaging/flathub/org.diskrete.Desktop.{yml,metainfo.xml,desktop}`), two-path Linux reproducible build verification (`packaging/scripts/verify_reproducible_linux.sh`), and the two-stage offline Ed25519 release signing ceremony (`packaging/scripts/sign_release_offline.mjs`, [`docs/RELEASE_SIGNING.md`](docs/RELEASE_SIGNING.md)).
- Verified `0.3.0` Linux 10,000-torrent scale benchmarks (`25.19 MiB` RSS at 1,000 seeds / `205 ms` load, `158.74 MiB` RSS at 10,000 seeds / `0.0093%` idle CPU / `136` FDs, `164.91 MiB` RSS and `0.0199%` idle CPU with `bt-api`, `16.00/16.00 MiB` write-cache burst cap at `15.00 Gbps`, `http_get_p99 = 4.878 ms`, `delta_sync_p99 = 0.063 ms`, and `0.242 µs/lookup` 1,000-token auth; see [`docs/benchmarks/v0.3-scale-report.md`](docs/benchmarks/v0.3-scale-report.md)).
