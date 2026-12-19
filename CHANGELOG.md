# Changelog

Notable changes to Diskrete are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.1] - 2026-12-19

- Improved download folder management on desktop: pick and approve any folder directly when adding a torrent, add or remove approved download folders cleanly in Settings (with native confirmation and automatic default-folder fallback), and persist your chosen default save folder across restarts.
- Fixed menus and popovers getting cut off behind the torrent list or Inspector panel: row overflow (`...`), Sort, and Tools menus now float cleanly above the layout, pressing `Escape` once closes only the active menu without closing the Inspector, and compact/mobile and Comfortable layouts now expose the same row actions and filters.
- Strengthened security boundaries across sandboxing, local IPC, VPN/proxy compartment locking, in-place updater verification, and web UI redirect/CSP handling, and added a built-in Debug Logs viewer in Settings for redacted local troubleshooting.
- Fixed a Windows debug crash in `diskrete-ctl` and added `--help` / `-h` usage output to both `diskrete-ctl` and `diskreted`.

### Technical Details

- Security & boundary hardening (`crates/bt-sys`, `crates/bt-net`, `crates/bt-core`, `crates/bt-api`, `crates/bt-app`, `tools/diskrete-wfp-helper`, `src-tauri`, `ui`):
  - Hardened `bt-api` auth/token scoping, `save_path` confinement, and IPv6/announce/passkey redaction across logs and error paths, and preserved persisted non-policy network settings across supervisor restarts when launch policy is unconfigured.
  - Added compartment reconciliation locking, SOCKS5 relay termination propagation, swarm/BEP 9 bounds, and bogon/cross-family filtering on external-IP hints in `bt-net` and `bt-core`.
  - Wired Windows AppContainer/Low-Integrity parser worker confinement, Linux x32 seccomp syscall blocking, WFP Named Pipe ACL/impersonation/elevation checks, handle-pinned updater staging, SQLite/vault atomicity fixes, strict UI meta CSP, stream URL pinning, modal secret clearing, and backslash/protocol-relative redirect rejection in `ui/src/security/urlSafety.ts`.
- Desktop UI, approved folders & CLI ergonomics (`crates/bt-app`, `src-tauri`, `ui`):
  - Portaled row overflow, Sort, and Tools/Columns popovers via `FloatingPopover` (`ui/src/components/FloatingPopover.tsx`), fixed single-`Escape` overlay layering, restored row overflow and toolbar parity across compact/mobile and Comfortable layouts, skipped collapsed groups during keyboard arrow navigation, reset `TrackerManagerModal` tab and passkey state on close, removed a stray em-dash from `LeakSelfTestModal`, and added the redacted Debug Logs modal.
  - Persisted `default_save_path` in `bt-api`/`bt-app`, added the trusted desktop `desktop_remove_approved_save_root` IPC command and Tauri capability permission with native confirmation and automatic default fallback, and updated `AddTorrentSheet`, `FirstRunWizard`, and `SettingsView`.
  - Fixed Windows debug stack overflow in `diskrete-ctl` via boxed async dispatch on an 8 MiB worker thread and added `--help` / `-h` usage output to `diskrete-ctl` and `diskreted`.
- Supply-chain, CI & protocol identity (`.github/workflows`, `packaging`, `README.md`, `crates/bt-net`):
  - Added automated OSS security auditing (`security-audit.yml` with Gitleaks, Trivy, OSV-Scanner, `pnpm audit`, Zizmor, Actionlint, ShellCheck, and OpenSSF Scorecard), pinned Docker base image digests, added Dependabot configuration with 7-day cooldowns, and documented planned Windows Authenticode signing via Microsoft Azure Artifact Signing.
  - Updated `0.4.1` protocol identity strings (`-DK0401-`, `Diskrete/0.4.1`, `"Diskrete 0.4.1"`; DHT `DK04` unchanged).

## [0.4.0] - 2026-12-12

- Redesigned the desktop and web interface around an Obsidian and Antique Gold theme (keeping Graphite, Midnight, Daylight, and alternate accent options), with a floating top capsule bar, a left instrument rail with live Swarm Telemetry orbital gauge and 60-second throughput graph, and refreshed dialogs, inspector console, and settings screens.
- Added Chrome/Brave-style in-place updating for standalone Windows (`.exe`) and Linux AppImage installs: opt-in automatic checks stage verified updates in the background, and clicking **Update and restart** or **Restart to update** re-verifies the Ed25519 signature and SHA-256 digest on disk, applies the update, and relaunches Diskrete.
- Centered and refreshed the app icons and Windows installer artwork across desktop, tray, and setup screens.

### Technical Details

- Desktop & web UI overhaul (`ui/src`, `ui/public/icons`, `src-tauri/icons`, `packaging/windows`):
  - Split `ui/src/styles/app.css` into scoped theme/motion/primitive tokens (`tokens.css`, `motion.css`, `primitives.css`) and per-view/per-modal stylesheets while preserving strict CSP, zero external requests, and tabular numerals on live telemetry.
  - Added `SwarmTelemetryCard` (`ui/src/components/SwarmTelemetryCard.tsx`) with an orbital speed gauge and toggleable 60-second sparkline, plus updated `BrandLogo`, `TorrentTable`, `InspectorPanel`, `SettingsView`, `FirstRunWizard`, `PairIntakeScreen`, `CommandPalette`, and all action modals.
  - Updated `ui/public/icons/icon*.svg`, `src-tauri/icons/*`, and `packaging/windows/wizard-*.png` (`328x628` light/dark and `110x110` small RGBA PNGs) to match the Obsidian and Antique Gold mark.
- In-place auto-updater (`crates/bt-sys`, `crates/bt-app`, `src-tauri`, `packaging/windows/diskrete.iss`, `ui`):
  - Added `InPlaceUpdateTarget`, `resolve_in_place_update_target`, `supports_in_place_update_apply`, and `apply_verified_in_place_update` in `crates/bt-sys/src/fs.rs`, plus `/LAUNCHAFTER=1` gated silent relaunch in `packaging/windows/diskrete.iss`.
  - Extended `ReleaseUpdater` in `crates/bt-app/src/updater.rs` to stage verified standalone updates during opt-in background checks and detect pre-staged verified files on disk while keeping `auto_check_enabled = false` by default.
  - Added `DesktopBridgeHandler::prepare_verified_update_install` in `crates/bt-app/src/desktop.rs` (confined to `<data_dir>/updates/<version>/`, re-hashing the file right before launch) and `desktop_install_verified_update` in `src-tauri/src/main.rs` with clean daemon teardown before launch.
  - Added `Update and restart`, `Restart to update`, and the compact sidebar update button in `UpdatesSettingsSection.tsx` and `App.tsx`.
- Reliability, packaging & identity updates (`tools/diskrete-wfp-helper`, `.github/workflows`, `crates/bt-net`, `crates/bt-dht`):
  - Fixed a Windows Named Pipe `FlushFileBuffers` race (`os error 233`) in `tools/diskrete-wfp-helper/src/ipc.rs`, added cross-OS desktop smoke checks in `ci.yml` and `release.yml`, and temporarily paused macOS CI/DMG builds.
  - Updated `0.4.0` protocol identity strings (`-DK0400-`, `Diskrete/0.4.0`, `"Diskrete 0.4.0"`, `DK04`).

## [0.3.3] - 2026-12-10

- Fixed slow connection and network detection on startup, and replaced the placeholder VPN route shown before the engine finishes loading with a neutral "Connecting..." status.
- Fixed a bug that could cause active downloads to stall down in the KB/s range and stay stuck there instead of recovering full speed.
- Fixed slow or unreachable peers blocking healthy peers from connecting.

### Technical Details

- Desktop & UI startup (`crates/bt-app`, `ui`):
  - Fixed `preload_bridge_script()` in `crates/bt-app/src/desktop.rs` so `subscribeDeltaSync` awaits `plugin:event|listen` registration (`ensureEventWiring().then(...)`) before invoking `desktop_subscribe_delta_sync`.
  - Raised supervisor `/api/v1/status` readiness probe timeouts from `250 ms` to `1,000 ms` in `crates/bt-app/src/supervisor.rs`.
  - Added bounded startup retries (`500 ms` to `2,000 ms`) and immediate re-hydration on `wsState === "connected"` for `getStatus`, `getAdminNetwork`, `getAutomationSchedule`, and `DesktopBridgeControlTransport.initEnvironment` in `ui/src/App.tsx`, plus a neutral `is-pending` `"Connecting..."` / `"Detecting network settings"` state in `ui/src/components/PrivacyStatusPill.tsx` and `ui/src/styles/app.css`.
- Transfer engine & peer dialing (`crates/bt-core`):
  - Fixed permanent idle-peer pipeline starvation in `crates/bt-core/src/swarm.rs`: `on_tick`, `complete_verified_piece`, `PeerWireEvent::Choke`, `PeerInboundMsg::Disconnected`, and endgame cancels now refill unchoked / allowed-fast peers whenever `in_flight_requests < max_pipeline` (ordered fastest-first), even when decayed `dl_bps == 0`.
  - Replaced single-block endgame picking in `crates/bt-core/src/picker.rs` (`pick_endgame_busy_blocks`) so stalled requested blocks under `max_partial_bytes` saturation recover in batches of up to `32` while excluding slow peers on saturated partials and keeping non-stalled true-endgame probes at `1` block.
  - Added `ConnectionLimiter::available_half_open` / `available_connections` in `crates/bt-core/src/peer_conn.rs` and `PeerTable::on_dial_deferred` in `crates/bt-core/src/peer_table.rs`; `crates/bt-core/src/shard.rs` now acquires dial permits synchronously before spawning without penalizing `fail_count`, sets `utp_config.connect_timeout_us` to `4 s` in `crates/bt-core/src/supervisor.rs`, and bounds dial timeouts to `5 s` TCP / `4 s` uTP / `3 s` fallback.
- Updated `0.3.3` protocol identity strings (`-DK0303-`, `Diskrete/0.3.3`, `"Diskrete 0.3.3"`).

## [0.3.2] - 2026-12-10

- Switched the Windows installer to Inno Setup 6 with light/dark mode support, crisp app branding, automatic shutdown during upgrades, and a fast post-install launch option.
- Speeded up app startup and shutdown so the window opens and closes cleanly without freezing.
- Synced all counters in the torrent details panel (speed, ETA, peers, progress, and session totals) to update cleanly together once per second.

### Technical Details

- Cached OS native root certificates once per process in `crates/bt-net/src/tls.rs` (`StrictTlsConfig::system_roots`).
- Overlapped `parser-worker` warmup, `exec-launcher` warmup, and optional Windows WFP status probing with `SessionSupervisor::start` in `crates/bt-app/src/daemon/mod.rs` while keeping sandbox and torrent-restore ordering guarantees intact.
- Added progressive `startup_poll_delay`, interrupted supervisor health polling immediately on shutdown via `tokio::select!`, aborted control-plane tasks concurrently, and joined session supervisor tasks under a shared `100 ms` timeout.
- Overlapped Tauri WebView creation with backend initialization in `src-tauri/src/main.rs` (after a fast single-instance lock pre-check) and hid the main window immediately on close or Quit before graceful daemon teardown.
- Updated `ui/src/state/useTorrentSync.ts` to coalesce pure numeric torrent telemetry updates onto one shared `1,000 ms` render tick with `font-variant-numeric: tabular-nums` on `.kv-val`, while flushing user actions and structural lifecycle changes immediately.
- Switched the Windows installer to Inno Setup 6 (`packaging/windows/diskrete.iss`), and updated `0.3.2` protocol identity strings (`-DK0302-`, `Diskrete/0.3.2`, `"Diskrete 0.3.2"`).

## [0.3.1] - 2026-12-10

- Fixed slow clearnet downloads and improved recovery when peers stall, alongside smoother 1-second speed and ETA readouts.
- Streamlined release downloads so every desktop platform has a single obvious installer, with custom branding on the Windows installer.
- Improved light-theme contrast, modal dialogs, and mobile table layout, and fixed remote browser WebSocket connections.

### Technical Details

- Improved clearnet download throughput, swarm peer discovery, tracker ramp-up, stall recovery, and 1 Hz download/upload rate smoothing.
- Fixed an RFC 6455 `WS_GUID` typo in `crates/bt-api/src/ws.rs`, the `<dialog>` backdrop-click lifecycle race in `ModalDialog`, early `Escape` key dismissal in `CommandPalette`, Daylight theme contrast, and added full mock (`pnpm --dir ui audit:ui`) and live (`pnpm --dir ui audit:live`) Playwright QA suites.
- Streamlined desktop release assets (`.exe`, `.dmg`, `.AppImage`, `.deb`, `.rpm`) and headless server `.tar.gz` bundles, branded the Windows installer, added `packaging/scripts/generate_release_notes.mjs`, and updated `0.3.1` protocol identity (`-DK0301-`, `Diskrete/0.3.1`, `"Diskrete 0.3.1"`).

## [0.3.0] - 2026-12-09

Initial public release of Diskrete (`diskreted`, `diskrete-ctl`, `diskrete-desktop`, and `diskrete-ui`) under `MPL-2.0`.

- Private by default: locks torrent and tracker traffic to your VPN interface or SOCKS5 proxy with kill-switch protection, DNS leak prevention, and private-tracker isolation.
- Hardlink-safe library management, quarantine screening for risky downloads, qBittorrent/Transmission migration, and optional remote Phone/Web and `*arr` API support.
- Built-in torrent creator, batch tracker manager, weekly speed schedules, and opt-in signed release update checks.

### Technical Details

- Core & protocol: BitTorrent v1, v2 (BEP 52 Merkle trees), and hybrid swarms over TCP, uTP (BEP 29 LEDBAT), and MSE/PE stream obfuscation; Kademlia DHT (`BEP 5`, `42`, `44`, `51`); strict BEP 27 `private=1` lockdown; `-DK0300-` / `Diskrete/0.3.0` identity and Stealth Mode ([`docs/PRIVATE_TRACKER_CONFORMANCE_REPORT.md`](docs/PRIVATE_TRACKER_CONFORMANCE_REPORT.md)).
- Network isolation & privilege separation: OS interface socket binding, kernel WFP / OS firewall integration, explicit assurance tiers, `#![forbid(unsafe_code)]` outside `crates/bt-sys`, Landlock/`seccomp-bpf`/Seatbelt/Job Object worker isolation, OS keystore secrets, and zero phone-home on startup.
- Storage, lifecycle, automation & scale: handle-pinned no-follow file confinement, MOTW / quarantine origin markers, low-space hysteresis, two-step orphan sweeper ([ADR 0001](docs/adr/0001-orphan-sweep-confirmation-token.md)), cross-OS hardlink cluster safety ([ADR 0002](docs/adr/0002-cross-os-hardlink-cluster-safety.md)), opt-in `/api/v2/*` `*arr` adapter, compartment-routed webhooks, opt-in Ed25519 verified updater, reproducible Linux builds ([`docs/RELEASE_SIGNING.md`](docs/RELEASE_SIGNING.md)), and `10,000`-torrent Linux scale verification ([`docs/benchmarks/v0.3-scale-report.md`](docs/benchmarks/v0.3-scale-report.md)).
