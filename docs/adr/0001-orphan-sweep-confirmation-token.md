# ADR 0001: Token-Bound Dry-Run Orphan Sweep Confirmation

- Status: Accepted
- Date: 2026-12-09
- Components: `bt-core::lifecycle` (`crates/bt-core/src/lifecycle/orphans.rs`), `bt-api` (`crates/bt-api/src/http/routes_lifecycle.rs`), `bt-app` (`crates/bt-app/src/cli/lifecycle.rs`), `ui/` (`OrphanSweeperModal.tsx`)

## Context

Download directories (`approved_save_roots` and `staging_dir`) often collect unowned files left behind by interrupted extractions, sidecar files, or previous clients. Automating cleanup introduces two failure modes:

1. TOCTOU drift between preview and sweep: a user previews an orphan scan (`POST /api/v1/automation/orphans/scan`), and before confirming the sweep (`POST /api/v1/automation/orphans/sweep`), a torrent finishes downloading, a `.bt_<id>.parts` file is written, or new files appear on disk. Sweeping blindly at confirmation time would delete files the user never reviewed.
2. Symlink/junction escapes and unbounded traversal: scanning arbitrary directories or moving files into quarantine could follow symlinks or NTFS reparse points outside `approved_save_roots`, or stall on deep directory trees.

## Decision

### Canonical Confined Ownership Index (`FileOwnershipIndex`)

`FileOwnershipIndex` is built from active torrents' `save_path`, `final_save_path`, `layout.storage.non_empty_spans()`, zero-length non-pad files, and `.bt_<id:016x>.parts` metadata files.

`scan_orphans` and `sweep_orphans` operate strictly inside canonicalized `approved_save_roots` and `staging_dir`. They reject symlink or reparse scan roots (`LifecycleError::SymlinkEscape`), skip symlink or reparse children (`refused_symlinks`), skip `.diskrete-quarantine` (`DEFAULT_QUARANTINE_DIR_NAME`) and marker files (`.noindex`, `.trackerignore`, `.nomedia`), and clamp traversal depth (`DEFAULT_ORPHAN_MAX_DEPTH = 16`, cap `64`) and entry count (`DEFAULT_ORPHAN_MAX_ENTRIES = 50_000`, cap `250_000`).

### Deterministic Content-Bound `confirmation_token` (`compute_confirmation_token`)

`scan_orphans` sorts discovered `OrphanEntry` items by `(root, rel_path)` and computes a domain-separated SHA-256 digest:

`SHA-256("diskrete:orphan-sweep:v1\0" || truncated || len || [(root, rel_path, size_bytes, modified_secs)...])`

`sweep_orphans` requires a non-empty `confirmation_token` (`400 BadRequest` / `missing_confirmation_token` if missing or blank), re-runs `scan_orphans_with_roots` with the same `OrphanScanLimits`, and compares `confirmation_token` in constant time (`409 Conflict` / `confirmation_token_mismatch` on mismatch or filesystem drift).

### Quarantine-First Default & RBAC Confinement

`OrphanSweepMode` defaults to `MoveToQuarantine`, moving candidates via `bt_sys::fs::rename_confined_noreplace` into `<root>/.diskrete-quarantine/<token_prefix_12>/...` after checking that `.diskrete-quarantine` is neither a symlink nor a reparse point. `Delete` (`bt_sys::fs::unlink_confined`) is an explicit secondary mode.

Both scan and sweep require `ApiAction::ManageAutomation` (`DesktopUi` or `Admin`) and run serialized behind `ApiRuntime::orphan_jobs` (`Semaphore(1)`) on `spawn_blocking`.

## Alternatives Considered

- Server-side ephemeral scan cache (opaque UUID): requires TTL state management and still needs a re-scan pass to catch on-disk changes. A deterministic SHA-256 token stays stateless across daemon restarts and CLI invocations while binding to exact file metadata.
- Client-supplied path list on sweep: increases request payload size on large trees and relies on the client not reordering or altering candidates.

## Consequences

- Stale or forged sweep requests fail closed with `409 Conflict` without touching any file, quarantine folders stay grouped per sweep token prefix, and no server-side scan state needs persistence.
- Any file added, removed, or modified inside an approved root between `scan` and `sweep` invalidates the token and requires a fresh `scan`, which is intentional.
