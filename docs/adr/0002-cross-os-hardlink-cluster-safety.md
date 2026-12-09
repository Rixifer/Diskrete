# ADR 0002: Cross-OS Hardlink Cluster Safety & Sibling-Safe Delete Guard

- Status: Accepted
- Date: 2026-12-09
- Components: `bt-sys::fs_identity` (`crates/bt-sys/src/fs_identity.rs`), `bt-disk::cluster_io` (`crates/bt-disk/src/cluster_io.rs`), `bt-core::cluster` (`crates/bt-core/src/cluster.rs`), `bt-api` (`crates/bt-api/src/http/routes_clusters.rs`, `crates/bt-api/src/qbt_compat.rs`), `ui/` (`ClusterSafetySection.tsx`, `ClusterRelocateModal.tsx`)

## Context

Cross-seeding tools (such as `cross-seed`) and media managers (`Sonarr` and `Radarr`) often share identical files across multiple torrents via OS hardlinks or overlapping `save_path` directories. Without link awareness, two failure modes happen:

1. Cluster duplication on move: moving one torrent breaks its hardlinks to sibling torrents or duplicates disk usage on cross-volume moves.
2. Sibling data destruction on delete: deleting a torrent with `delete_files=true` (or `/api/v2/torrents/delete?deleteFiles=true`) when another torrent shares the same canonical path removes files still seeded by the sibling.

Diskrete also enforces `#![forbid(unsafe_code)]` in `bt-disk`, `bt-core`, and `bt-api`, Miri verification on Unix `bt-sys`, and BEP 27 private-tracker isolation.

## Decision

### Isolated Cross-OS Local File Identity (`crates/bt-sys/src/fs_identity.rs`)

All OS file-identity syscalls stay inside `bt-sys`, exposing `OsFileIdentity { device_id: u64, file_id: u128, link_count: u64 }` and `OsFileKey { device_id: u64, file_id: u128 }`:

- Unix/Linux/macOS: `open_confined_dir_unix` + `fstatat_nofollow` (`AT_SYMLINK_NOFOLLOW`) reads `(st_dev, st_ino, st_nlink)`, rejecting symlinks (`ELOOP`) and non-regular files.
- Windows: `win_open_raw_handle(..., FILE_FLAG_OPEN_REPARSE_POINT)` + `verify_opened_handle_confined_inner` + `GetFileInformationByHandle` / `GetFileInformationByHandleEx(FileIdInfo)` reads `(VolumeSerialNumber, 128-bit FileId, nNumberOfLinks)` and rejects `FILE_ATTRIBUTE_REPARSE_POINT`.
- Live filesystem identity tests carry `#[cfg(not(miri))]` so `bt-sys` stays Miri-clean, and file identities remain strictly local (never sent in BitTorrent wire, tracker, or DHT messages).

### Link-Preserving Cluster Relocation (`bt_disk::cluster_io` & `bt_core::cluster`)

`TorrentClusterIndex` computes connected components across torrents linked by `(device_id, file_id)` or canonical path overlap inside `approved_save_roots`. `relocate_torrent_cluster` pauses active cluster members, flushes and unregisters disk layouts, and invokes `relocate_cluster_files` (`DesktopUi` or `Admin`, `approved_save_roots`-confined):

- Same volume: `hardlink_confined_noreplace` (`linkat` on Unix, `CreateHardLinkW` with post-link handle/identity checks on Windows), falling back to `rename_confined_file_noreplace_or_exdev` if the filesystem refuses hardlinks.
- Cross volume: streams one SHA-256-verified copy per unique `FileIdentityKey` to the destination volume (with URL-free MOTW stamping), then hardlinks sibling entries on the destination volume against that primary copy.
- Atomicity and rollback: any staging failure rolls back created links, copies, and renames before returning an error; only after staging succeeds are source links unlinked and `save_path` / resume records updated atomically across all cluster members.

### Fail-Closed Sibling-Safe Delete Guard (`409 Conflict` across `/api/v1` and `/api/v2`)

On `DELETE /api/v1/torrents/{id}?delete_files=true` and `POST /api/v2/torrents/delete` (`deleteFiles=true`), if any targeted torrent belongs to a hardlink or same-path cluster and `delete_mode` is omitted, the API fails closed with `409 Conflict` (`LinkedClusterConflictResponse` listing sibling IDs, names, and shared counts) without modifying any torrent or file.

Callers must supply an explicit mode (`delete_mode` or `deleteMode`):

- `unlink_torrent_only`: removes only the target torrent and unlinks files that do not share an identical canonical path with a surviving sibling, preserving hardlinked and same-path sibling files.
- `delete_entire_cluster`: removes every member of the connected cluster and deletes all associated files; restricted to `DesktopUi` and `Admin` (`403` to `ArrAutomation`, `StandardRemote`, `ReadOnly`, and `StreamOnly`).

## Alternatives Considered

- Hashing file contents instead of querying OS inode/file-ID: too much I/O on multi-terabyte seeding libraries and cannot distinguish identical copies from hardlinked extents.
- Silently defaulting `delete_files=true` to `unlink_torrent_only`: leaves users and `*arr` clients unaware of cross-seeded siblings and hides accidental full-cluster deletes or retained space; failing closed with `409 Conflict` forces an explicit choice.

## Consequences

- Same-volume moves preserve hardlinks, cross-volume moves deduplicate linked siblings instead of multiplying disk usage, and `*arr` or UI deletes cannot silently delete a cross-seeded sibling's data.
- Cluster inspection and delete pre-checks perform confined stat calls proportional to a torrent's file count, serialized behind `ApiRuntime::cluster_jobs` (`Semaphore(1)`).
