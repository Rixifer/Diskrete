//! Deterministic streaming `.torrent` creator (`v1`, BEP 52 `v2`, and `Hybrid`)
//! supporting `private=1`, `info["source"]`, automatic piece-size tuning,
//! exclusion globs, symlink refusal, and an isolated low-priority hash pool.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, Metadata};
use std::io::Read as _;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::Duration;

use bt_bencode::BencodeValue;
use sha1::{Digest as _, Sha1};
use thiserror::Error;

use crate::merkle::{
    MERKLE_BLOCK_SIZE, merkle_root_from_file_bytes, merkle_root_from_nodes,
    merkle_root_from_piece_layer, sha256,
};
use crate::path::MAX_PATH_DEPTH;
use crate::torrent::{
    MAX_PIECES, creator_decode_limits, parse_torrent_with_limits, sanitize_http_url,
    sanitize_tracker_url,
};
use crate::{MetainfoError, TorrentMetainfo, TorrentVersion, make_magnet_from_metainfo};

/// Minimum allowed piece length (16 KiB, matching BEP 52 leaf block size).
pub const MIN_PIECE_LENGTH: u32 = 16_384;
/// Maximum automatic piece length (32 MiB) to stay compatible with private tracker caps.
pub const MAX_AUTO_PIECE_LENGTH: u32 = 32 * 1024 * 1024;
/// Maximum explicit piece length accepted by the creator (64 MiB).
pub const MAX_EXPLICIT_PIECE_LENGTH: u32 = 64 * 1024 * 1024;
/// Maximum number of files permitted when creating a torrent.
pub const MAX_CREATOR_FILES: usize = 200_000;
/// Maximum number of exclusion globs permitted.
pub const MAX_CREATOR_GLOBS: usize = 128;
/// Maximum length of a single exclusion glob pattern in bytes.
pub const MAX_CREATOR_GLOB_LEN: usize = 256;
/// Maximum comment length in bytes.
pub const MAX_COMMENT_BYTES: usize = 4_096;
/// Maximum `info["source"]` tag length in bytes.
pub const MAX_SOURCE_TAG_BYTES: usize = 128;
/// Default OS metadata & partial-download globs excluded from created torrents.
pub const DEFAULT_EXCLUDE_GLOBS: &[&str] = &[
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "*.part",
    "*.!qB",
    "*.!ut",
    "*.tmp",
    "*.swp",
    ".Spotlight-V100",
    ".Trashes",
    "@eaDir",
    "__MACOSX",
];
/// Default `created by` string emitted when deterministic mode is disabled.
pub const DEFAULT_CREATED_BY: &str = concat!("Diskrete/", env!("CARGO_PKG_VERSION"));

const TARGET_MAX_AUTO_PIECES: u64 = 1_536;
const LARGE_PIECE_WORKER_CAP_THRESHOLD: u32 = 16 * 1024 * 1024;
const YIELD_EVERY_N_PIECES: usize = 4;
const ZERO_PAD_BUF: [u8; MERKLE_BLOCK_SIZE] = [0_u8; MERKLE_BLOCK_SIZE];

/// Errors returned while validating inputs or hashing files for a new `.torrent`.
#[derive(Debug, Error)]
pub enum CreateTorrentError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("metainfo verification failed: {0}")]
    Metainfo(#[from] MetainfoError),
    #[error("invalid torrent creation option: {0}")]
    InvalidOption(String),
    #[error("source contains no non-empty regular files")]
    EmptySource,
    #[error("unsupported file type at '{0}'")]
    UnsupportedFileType(String),
    #[error("file count exceeded maximum ({limit})")]
    TooManyFiles { limit: usize },
    #[error("piece count {count} exceeds maximum ({limit})")]
    TooManyPieces { count: u64, limit: u64 },
    #[error("torrent creation cancelled")]
    Cancelled,
}

/// Configuration options for [`create_torrent_from_path`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateTorrentOptions {
    pub version: TorrentVersion,
    pub piece_length: Option<u32>,
    pub is_private: bool,
    pub source: Option<String>,
    pub name_override: Option<String>,
    pub tracker_tiers: Vec<Vec<String>>,
    pub web_seeds: Vec<String>,
    pub comment: Option<String>,
    pub created_by: Option<String>,
    pub creation_date: Option<i64>,
    pub use_default_excludes: bool,
    pub exclude_globs: Vec<String>,
    pub hash_threads: Option<usize>,
    pub yield_between_pieces: bool,
}

impl Default for CreateTorrentOptions {
    fn default() -> Self {
        Self {
            version: TorrentVersion::V1,
            piece_length: None,
            is_private: false,
            source: None,
            name_override: None,
            tracker_tiers: Vec::new(),
            web_seeds: Vec::new(),
            comment: None,
            created_by: Some(DEFAULT_CREATED_BY.to_owned()),
            creation_date: None,
            use_default_excludes: true,
            exclude_globs: Vec::new(),
            hash_threads: None,
            yield_between_pieces: true,
        }
    }
}

/// Progress update delivered while hashing torrent pieces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateTorrentProgress {
    pub pieces_hashed: u64,
    pub total_pieces: u64,
    pub bytes_hashed: u64,
    pub total_bytes: u64,
}

/// Validated `.torrent` payload and summary produced by the creator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedTorrent {
    pub torrent_bytes: Vec<u8>,
    pub metainfo: TorrentMetainfo,
    pub is_single_file: bool,
    pub total_size: u64,
    pub piece_length: u32,
    pub piece_count: u64,
    pub file_count: usize,
    pub excluded_count: usize,
    pub excluded_sample: Vec<String>,
    pub skipped_symlinks: usize,
    pub magnet_uri: Option<String>,
    pub warnings: Vec<String>,
}

/// Selects a deterministic power-of-two piece length targeting <= `1_536` pieces
/// (capped at 32 MiB unless needed to keep piece count <= `MAX_PIECES`).
#[must_use]
pub fn recommend_piece_length(total_size: u64) -> u32 {
    let mut pl = MIN_PIECE_LENGTH;
    while pl < MAX_AUTO_PIECE_LENGTH && total_size.div_ceil(u64::from(pl)) > TARGET_MAX_AUTO_PIECES
    {
        pl = pl.saturating_mul(2);
    }
    while pl < MAX_EXPLICIT_PIECE_LENGTH && total_size.div_ceil(u64::from(pl)) > MAX_PIECES {
        pl = pl.saturating_mul(2);
    }
    pl
}

/// Parses a human piece-size string (`"262144"`, `"256K"`, `"256KiB"`, `"1M"`, `"16MiB"`)
/// into a validated power-of-two byte count in `[MIN_PIECE_LENGTH, MAX_EXPLICIT_PIECE_LENGTH]`.
pub fn parse_piece_size_str(raw: &str) -> Result<u32, CreateTorrentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CreateTorrentError::InvalidOption(
            "piece size cannot be empty".to_owned(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let (num_part, mul): (&str, u64) = if let Some(p) = lower.strip_suffix("kib") {
        (p, 1024)
    } else if let Some(p) = lower.strip_suffix('k') {
        (p, 1024)
    } else if let Some(p) = lower.strip_suffix("mib") {
        (p, 1024 * 1024)
    } else if let Some(p) = lower.strip_suffix('m') {
        (p, 1024 * 1024)
    } else if let Some(p) = lower.strip_suffix('b') {
        (p, 1)
    } else {
        (lower.as_str(), 1)
    };
    let num: u64 = num_part.trim().parse().map_err(|_| {
        CreateTorrentError::InvalidOption(format!("invalid piece size '{trimmed}'"))
    })?;
    let bytes = num
        .checked_mul(mul)
        .ok_or_else(|| CreateTorrentError::InvalidOption("piece size overflows u64".to_owned()))?;
    let val = u32::try_from(bytes).map_err(|_| {
        CreateTorrentError::InvalidOption(format!(
            "piece size '{trimmed}' exceeds maximum {MAX_EXPLICIT_PIECE_LENGTH} bytes"
        ))
    })?;
    validate_explicit_piece_length(val)?;
    Ok(val)
}

fn validate_explicit_piece_length(pl: u32) -> Result<u32, CreateTorrentError> {
    if !pl.is_power_of_two() || !(MIN_PIECE_LENGTH..=MAX_EXPLICIT_PIECE_LENGTH).contains(&pl) {
        return Err(CreateTorrentError::InvalidOption(format!(
            "piece length {pl} must be a power of two between {MIN_PIECE_LENGTH} and {MAX_EXPLICIT_PIECE_LENGTH}"
        )));
    }
    Ok(pl)
}

/// Iterative ReDoS-free wildcard glob matcher supporting `*`, `?`, and `**`.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut prev = vec![false; t.len().saturating_add(1)];
    if let Some(slot) = prev.get_mut(0) {
        *slot = true;
    }

    let mut i = 0_usize;
    while i < p.len() {
        let ch = p.get(i).copied().unwrap_or('\0');
        // Collapse consecutive `*` characters so `**` matches identically in O(T) time.
        if ch == '*' {
            while p.get(i.saturating_add(1)) == Some(&'*') {
                i = i.saturating_add(1);
            }
        }
        let mut curr = vec![false; t.len().saturating_add(1)];
        if ch == '*' {
            let mut matched_prefix = prev.first().copied().unwrap_or(false);
            if let Some(slot) = curr.get_mut(0) {
                *slot = matched_prefix;
            }
            for j in 1..=t.len() {
                if prev.get(j).copied().unwrap_or(false) {
                    matched_prefix = true;
                }
                if let Some(slot) = curr.get_mut(j) {
                    *slot = matched_prefix;
                }
            }
        } else {
            for j in 1..=t.len() {
                let prev_match = prev.get(j.saturating_sub(1)).copied().unwrap_or(false);
                if prev_match {
                    let t_ch = t.get(j.saturating_sub(1)).copied().unwrap_or('\0');
                    let char_matches = ch == '?' || ch == t_ch;
                    if let Some(slot) = curr.get_mut(j) {
                        *slot = char_matches;
                    }
                }
            }
        }
        prev = curr;
        i = i.saturating_add(1);
    }

    prev.get(t.len()).copied().unwrap_or(false)
}

fn matches_any_exclude(globs: &[String], rel_slash_path: &str, basename: &str) -> bool {
    globs
        .iter()
        .any(|pat| glob_match(pat, basename) || glob_match(pat, rel_slash_path))
}

/// Creates a deterministic `.torrent` from a regular file or directory at `source_path`.
pub fn create_torrent_from_path(
    source_path: &Path,
    options: &CreateTorrentOptions,
) -> Result<CreatedTorrent, CreateTorrentError> {
    create_torrent_from_path_with_hooks(source_path, options, None, None)
}

/// Progress callback trait alias kept concise for callers.
pub type CreateProgressCallback<'a> = &'a (dyn Fn(CreateTorrentProgress) + Send + Sync);

/// Creates a deterministic `.torrent` with optional cancellation flag and progress callback.
pub fn create_torrent_from_path_with_hooks(
    source_path: &Path,
    options: &CreateTorrentOptions,
    cancel: Option<&AtomicBool>,
    progress_cb: Option<CreateProgressCallback<'_>>,
) -> Result<CreatedTorrent, CreateTorrentError> {
    if is_cancelled(cancel) {
        return Err(CreateTorrentError::Cancelled);
    }

    let validated = ValidatedOptions::from_raw(options)?;
    let (discovered, name_raw, is_single_file) =
        discover_source_tree(source_path, &validated, cancel)?;

    let total_size = discovered.total_size;
    let piece_length = match validated.piece_length {
        Some(pl) => pl,
        None => recommend_piece_length(total_size),
    };

    let piece_count = compute_total_pieces(validated.version, &discovered.files, piece_length)?;
    if piece_count > MAX_PIECES {
        return Err(CreateTorrentError::TooManyPieces {
            count: piece_count,
            limit: MAX_PIECES,
        });
    }

    let workers = resolve_worker_count(validated.hash_threads, piece_length);
    let progress = HashProgressState {
        pieces_hashed: AtomicU64::new(0),
        bytes_hashed: AtomicU64::new(0),
        total_pieces: piece_count,
        total_bytes: total_size,
        cb: progress_cb,
    };

    let hashed = match validated.version {
        TorrentVersion::V1 => hash_v1_layout(
            &discovered.files,
            piece_length,
            workers,
            validated.yield_between_pieces,
            cancel,
            &progress,
        )?,
        TorrentVersion::V2 | TorrentVersion::Hybrid => hash_v2_or_hybrid_layout(
            validated.version,
            &discovered.files,
            piece_length,
            workers,
            validated.yield_between_pieces,
            cancel,
            &progress,
        )?,
    };

    let torrent_bytes = build_bencoded_torrent(
        &validated,
        is_single_file,
        &name_raw,
        piece_length,
        &discovered.files,
        hashed,
    )?;

    let metainfo =
        parse_torrent_with_limits(&torrent_bytes, creator_decode_limits(torrent_bytes.len()))?;
    let magnet_uri = if metainfo.is_private {
        None
    } else {
        Some(make_magnet_from_metainfo(&metainfo))
    };

    let mut warnings = Vec::new();
    if let Some(w) = metainfo.public_passkeyed_trackers_warning() {
        warnings.push(w);
    }
    if validated.is_private && validated.version != TorrentVersion::V1 {
        warnings.push(
            "private=1 with v2/hybrid format: verify your private tracker accepts BEP 52 before uploading"
                .to_owned(),
        );
    }

    Ok(CreatedTorrent {
        torrent_bytes,
        metainfo,
        is_single_file,
        total_size,
        piece_length,
        piece_count,
        file_count: discovered.files.len(),
        excluded_count: discovered.excluded_count,
        excluded_sample: discovered.excluded_sample,
        skipped_symlinks: discovered.skipped_symlinks,
        magnet_uri,
        warnings,
    })
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

struct HashProgressState<'a> {
    pieces_hashed: AtomicU64,
    bytes_hashed: AtomicU64,
    total_pieces: u64,
    total_bytes: u64,
    cb: Option<CreateProgressCallback<'a>>,
}

impl HashProgressState<'_> {
    fn record_piece(&self, bytes: u64) {
        let pieces_hashed = self
            .pieces_hashed
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
            .min(self.total_pieces);
        let bytes_hashed = self
            .bytes_hashed
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes)
            .min(self.total_bytes);
        if let Some(cb) = self.cb {
            cb(CreateTorrentProgress {
                pieces_hashed,
                total_pieces: self.total_pieces,
                bytes_hashed,
                total_bytes: self.total_bytes,
            });
        }
    }
}

struct ValidatedOptions {
    version: TorrentVersion,
    piece_length: Option<u32>,
    is_private: bool,
    source: Option<String>,
    name_override: Option<String>,
    tracker_tiers: Vec<Vec<String>>,
    web_seeds: Vec<String>,
    comment: Option<String>,
    created_by: Option<String>,
    creation_date: Option<i64>,
    globs: Vec<String>,
    hash_threads: Option<usize>,
    yield_between_pieces: bool,
}

impl ValidatedOptions {
    fn from_raw(raw: &CreateTorrentOptions) -> Result<Self, CreateTorrentError> {
        let piece_length = raw
            .piece_length
            .map(validate_explicit_piece_length)
            .transpose()?;

        let source = match raw
            .source
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => {
                if s.len() > MAX_SOURCE_TAG_BYTES || s.bytes().any(|b| b < 0x20 || b == 0x7F) {
                    return Err(CreateTorrentError::InvalidOption(
                        "source tag contains control characters or exceeds 128 bytes".to_owned(),
                    ));
                }
                Some(s.to_owned())
            }
            None => None,
        };

        let name_override = match raw
            .name_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(n) => {
                validate_component_name(n)?;
                Some(n.to_owned())
            }
            None => None,
        };

        let mut tracker_tiers = Vec::new();
        for tier in &raw.tracker_tiers {
            let mut clean_urls = Vec::new();
            for url in tier {
                let trimmed = url.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let clean = sanitize_tracker_url(trimmed.as_bytes()).ok_or_else(|| {
                    CreateTorrentError::InvalidOption(format!(
                        "invalid tracker URL '{trimmed}': expected http://, https://, or udp://"
                    ))
                })?;
                if !clean_urls.contains(&clean) {
                    clean_urls.push(clean);
                }
            }
            if !clean_urls.is_empty() {
                tracker_tiers.push(clean_urls);
            }
        }

        let mut web_seeds = Vec::new();
        for seed in &raw.web_seeds {
            let trimmed = seed.trim();
            if trimmed.is_empty() {
                continue;
            }
            let clean = sanitize_http_url(trimmed.as_bytes()).ok_or_else(|| {
                CreateTorrentError::InvalidOption(format!(
                    "invalid web seed URL '{trimmed}': expected http:// or https://"
                ))
            })?;
            if !web_seeds.contains(&clean) {
                web_seeds.push(clean);
            }
        }

        let comment = match raw
            .comment
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(c) => {
                if c.len() > MAX_COMMENT_BYTES || c.contains('\0') {
                    return Err(CreateTorrentError::InvalidOption(
                        "comment contains NUL or exceeds 4096 bytes".to_owned(),
                    ));
                }
                Some(c.to_owned())
            }
            None => None,
        };

        let created_by = match raw
            .created_by
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(cb) => {
                if cb.len() > 256 || cb.bytes().any(|b| b < 0x20 || b == 0x7F) {
                    return Err(CreateTorrentError::InvalidOption(
                        "created_by contains control characters or exceeds 256 bytes".to_owned(),
                    ));
                }
                Some(cb.to_owned())
            }
            None => None,
        };

        if raw.exclude_globs.len() > MAX_CREATOR_GLOBS {
            return Err(CreateTorrentError::InvalidOption(format!(
                "too many exclusion globs (max {MAX_CREATOR_GLOBS})"
            )));
        }

        let mut globs = Vec::new();
        if raw.use_default_excludes {
            for &pat in DEFAULT_EXCLUDE_GLOBS {
                globs.push(pat.to_owned());
            }
        }
        for pat in &raw.exclude_globs {
            let normalized = pat.trim().replace('\\', "/");
            if normalized.is_empty() {
                continue;
            }
            if normalized.len() > MAX_CREATOR_GLOB_LEN || normalized.contains('\0') {
                return Err(CreateTorrentError::InvalidOption(
                    "exclude glob invalid or exceeds 256 bytes".to_owned(),
                ));
            }
            globs.push(normalized);
        }

        Ok(Self {
            version: raw.version,
            piece_length,
            is_private: raw.is_private,
            source,
            name_override,
            tracker_tiers,
            web_seeds,
            comment,
            created_by,
            creation_date: raw.creation_date,
            globs,
            hash_threads: raw.hash_threads,
            yield_between_pieces: raw.yield_between_pieces,
        })
    }
}

fn validate_component_name(comp: &str) -> Result<(), CreateTorrentError> {
    if comp.is_empty()
        || comp == "."
        || comp == ".."
        || comp.contains('/')
        || comp.contains('\\')
        || comp.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(CreateTorrentError::InvalidOption(format!(
            "illegal torrent path or name component {comp:?}"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct DiscoveredFile {
    disk_path: PathBuf,
    rel_components: Vec<Vec<u8>>,
    length: u64,
    #[cfg(unix)]
    dev_ino: (u64, u64),
}

fn discovered_file_from_meta(
    disk_path: PathBuf,
    rel_components: Vec<Vec<u8>>,
    meta: &Metadata,
) -> DiscoveredFile {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        DiscoveredFile {
            disk_path,
            rel_components,
            length: meta.len(),
            dev_ino: (meta.dev(), meta.ino()),
        }
    }
    #[cfg(not(unix))]
    {
        DiscoveredFile {
            disk_path,
            rel_components,
            length: meta.len(),
        }
    }
}

#[cfg(unix)]
const UNIX_NOFOLLOW_NONBLOCK_FLAGS: i32 = {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "s390x"
        )
    ))]
    {
        0o400_000 | 0o4_000
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000 | 0o4_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd"
    ))]
    {
        0x0100 | 0x0004
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv64",
                target_arch = "loongarch64",
                target_arch = "s390x",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd"
    )))]
    {
        0
    }
};

#[cfg(unix)]
fn is_symlink_loop_err(err: &std::io::Error, path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    const ELOOP_ERRNO: Option<i32> = Some(40);
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd"
    ))]
    const ELOOP_ERRNO: Option<i32> = Some(62);
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd"
    )))]
    const ELOOP_ERRNO: Option<i32> = None;

    if ELOOP_ERRNO.is_some() && err.raw_os_error() == ELOOP_ERRNO {
        return true;
    }
    std::fs::symlink_metadata(path).is_ok_and(|meta| is_symlink_or_reparse_point(&meta))
}

fn open_discovered_regular_file(f: &DiscoveredFile) -> Result<File, CreateTorrentError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        if UNIX_NOFOLLOW_NONBLOCK_FLAGS != 0 {
            opts.custom_flags(UNIX_NOFOLLOW_NONBLOCK_FLAGS);
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = match opts.open(&f.disk_path) {
        Ok(file) => file,
        Err(err) => {
            #[cfg(unix)]
            if is_symlink_loop_err(&err, &f.disk_path) {
                return Err(CreateTorrentError::UnsupportedFileType(
                    f.disk_path.to_string_lossy().into_owned(),
                ));
            }
            return Err(CreateTorrentError::Io(err));
        }
    };

    let meta = file.metadata()?;
    if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
        return Err(CreateTorrentError::UnsupportedFileType(
            f.disk_path.to_string_lossy().into_owned(),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (meta.dev(), meta.ino()) != f.dev_ino {
            return Err(CreateTorrentError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "source file identity changed after discovery at '{}'",
                    f.disk_path.display()
                ),
            )));
        }
    }

    if meta.len() != f.length {
        return Err(CreateTorrentError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "source file length changed after discovery at '{}'",
                f.disk_path.display()
            ),
        )));
    }

    Ok(file)
}

struct DiscoveredTree {
    files: Vec<DiscoveredFile>,
    total_size: u64,
    excluded_count: usize,
    excluded_sample: Vec<String>,
    skipped_symlinks: usize,
}

#[cfg(windows)]
fn is_symlink_or_reparse_point(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse_point(meta: &Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn check_regular_or_dir(meta: &Metadata, path: &Path) -> Result<bool, CreateTorrentError> {
    if is_symlink_or_reparse_point(meta) {
        return Err(CreateTorrentError::UnsupportedFileType(
            path.to_string_lossy().into_owned(),
        ));
    }
    if meta.is_file() {
        return Ok(false);
    }
    if meta.is_dir() {
        return Ok(true);
    }
    Err(CreateTorrentError::UnsupportedFileType(
        path.to_string_lossy().into_owned(),
    ))
}

fn discover_source_tree(
    source_path: &Path,
    opts: &ValidatedOptions,
    cancel: Option<&AtomicBool>,
) -> Result<(DiscoveredTree, Vec<u8>, bool), CreateTorrentError> {
    let root_meta = std::fs::symlink_metadata(source_path)?;
    let is_dir = check_regular_or_dir(&root_meta, source_path)?;

    let raw_fs_name = source_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            CreateTorrentError::InvalidOption(
                "source path has missing or non-UTF-8 file name".to_owned(),
            )
        })?
        .to_owned();

    let effective_name = match opts.name_override {
        Some(ref name) => name.clone(),
        None => {
            validate_component_name(&raw_fs_name)?;
            raw_fs_name
        }
    };

    if !is_dir {
        let len = root_meta.len();
        if len == 0 {
            return Err(CreateTorrentError::EmptySource);
        }
        return Ok((
            DiscoveredTree {
                files: vec![discovered_file_from_meta(
                    source_path.to_path_buf(),
                    vec![effective_name.as_bytes().to_vec()],
                    &root_meta,
                )],
                total_size: len,
                excluded_count: 0,
                excluded_sample: Vec::new(),
                skipped_symlinks: 0,
            },
            effective_name.into_bytes(),
            true,
        ));
    }

    struct WalkDir {
        disk_dir: PathBuf,
        rel_components: Vec<Vec<u8>>,
        rel_slash: String,
    }

    let mut stack = vec![WalkDir {
        disk_dir: source_path.to_path_buf(),
        rel_components: Vec::new(),
        rel_slash: String::new(),
    }];

    let mut files: Vec<DiscoveredFile> = Vec::new();
    let mut total_size: u64 = 0;
    let mut excluded_count: usize = 0;
    let mut excluded_sample: Vec<String> = Vec::new();
    let mut skipped_symlinks: usize = 0;
    let max_i64_u64 = u64::try_from(i64::MAX).unwrap_or(u64::MAX);

    while let Some(dir) = stack.pop() {
        if is_cancelled(cancel) {
            return Err(CreateTorrentError::Cancelled);
        }
        let entries = std::fs::read_dir(&dir.disk_dir)?;
        for entry_res in entries {
            let entry = entry_res?;
            let entry_path = entry.path();
            let meta = std::fs::symlink_metadata(&entry_path)?;
            if is_symlink_or_reparse_point(&meta) {
                skipped_symlinks = skipped_symlinks.saturating_add(1);
                continue;
            }
            if !meta.is_file() && !meta.is_dir() {
                return Err(CreateTorrentError::UnsupportedFileType(
                    entry_path.to_string_lossy().into_owned(),
                ));
            }
            let file_name_os = entry.file_name();
            let Some(name_str) = file_name_os.to_str() else {
                return Err(CreateTorrentError::InvalidOption(format!(
                    "non-UTF-8 path component inside '{}'",
                    dir.disk_dir.display()
                )));
            };
            validate_component_name(name_str)?;

            let depth = dir.rel_components.len().saturating_add(1);
            if depth > MAX_PATH_DEPTH {
                return Err(CreateTorrentError::Metainfo(
                    MetainfoError::PathDepthExceeded {
                        limit: MAX_PATH_DEPTH,
                    },
                ));
            }

            let rel_slash = if dir.rel_slash.is_empty() {
                name_str.to_owned()
            } else {
                format!("{}/{}", dir.rel_slash, name_str)
            };

            if matches_any_exclude(&opts.globs, &rel_slash, name_str) {
                excluded_count = excluded_count.saturating_add(1);
                if excluded_sample.len() < 32 {
                    excluded_sample.push(rel_slash);
                }
                continue;
            }

            let mut next_components = dir.rel_components.clone();
            next_components.push(name_str.as_bytes().to_vec());

            if meta.is_dir() {
                stack.push(WalkDir {
                    disk_dir: entry_path,
                    rel_components: next_components,
                    rel_slash,
                });
            } else {
                if files.len() >= MAX_CREATOR_FILES {
                    return Err(CreateTorrentError::TooManyFiles {
                        limit: MAX_CREATOR_FILES,
                    });
                }
                let len = meta.len();
                total_size = total_size.checked_add(len).ok_or_else(|| {
                    CreateTorrentError::InvalidOption("total torrent size overflows u64".to_owned())
                })?;
                if total_size > max_i64_u64 {
                    return Err(CreateTorrentError::InvalidOption(
                        "total torrent size exceeds i64::MAX".to_owned(),
                    ));
                }
                files.push(discovered_file_from_meta(
                    entry_path,
                    next_components,
                    &meta,
                ));
            }
        }
    }

    files.sort_by(|a, b| a.rel_components.cmp(&b.rel_components));
    if files.is_empty() || total_size == 0 {
        return Err(CreateTorrentError::EmptySource);
    }

    Ok((
        DiscoveredTree {
            files,
            total_size,
            excluded_count,
            excluded_sample,
            skipped_symlinks,
        },
        effective_name.into_bytes(),
        false,
    ))
}

fn compute_total_pieces(
    version: TorrentVersion,
    files: &[DiscoveredFile],
    piece_length: u32,
) -> Result<u64, CreateTorrentError> {
    let pl = u64::from(piece_length);
    match version {
        TorrentVersion::V1 => {
            let total: u64 = files
                .iter()
                .fold(0_u64, |acc, f| acc.saturating_add(f.length));
            Ok(total.div_ceil(pl))
        }
        TorrentVersion::V2 | TorrentVersion::Hybrid => {
            let mut total: u64 = 0;
            for f in files {
                if f.length > 0 {
                    total = total.checked_add(f.length.div_ceil(pl)).ok_or(
                        CreateTorrentError::TooManyPieces {
                            count: u64::MAX,
                            limit: MAX_PIECES,
                        },
                    )?;
                }
            }
            Ok(total)
        }
    }
}

fn resolve_worker_count(explicit: Option<usize>, piece_length: u32) -> usize {
    let raw = match explicit {
        Some(n) => n.clamp(1, 16),
        None => {
            let cpus = std::thread::available_parallelism()
                .map(NonZeroUsize::get)
                .unwrap_or(2);
            (cpus / 2).clamp(1, 4)
        }
    };
    if piece_length >= LARGE_PIECE_WORKER_CAP_THRESHOLD {
        raw.min(2)
    } else {
        raw
    }
}

struct HashedPayload {
    v1_pieces: Vec<[u8; 20]>,
    v2_file_roots: Vec<Option<[u8; 32]>>,
    piece_layers: BTreeMap<[u8; 32], Vec<[u8; 32]>>,
}

const QUEUE_WAIT_POLL: Duration = Duration::from_millis(25);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueuePushError {
    Cancelled,
    Aborted,
    Poisoned,
}

#[derive(Debug)]
enum QueuePop<T> {
    Job(T),
    Done,
    Aborted,
}

enum QueueStreamError {
    Torrent(CreateTorrentError),
    WorkerAborted,
}

impl From<std::io::Error> for QueueStreamError {
    fn from(err: std::io::Error) -> Self {
        Self::Torrent(CreateTorrentError::Io(err))
    }
}

impl From<CreateTorrentError> for QueueStreamError {
    fn from(err: CreateTorrentError) -> Self {
        Self::Torrent(err)
    }
}

impl From<QueuePushError> for QueueStreamError {
    fn from(err: QueuePushError) -> Self {
        match err {
            QueuePushError::Cancelled => Self::Torrent(CreateTorrentError::Cancelled),
            QueuePushError::Aborted => Self::WorkerAborted,
            QueuePushError::Poisoned => Self::Torrent(CreateTorrentError::InvalidOption(
                "hash job queue mutex poisoned".to_owned(),
            )),
        }
    }
}

struct JobQueueState<T> {
    items: VecDeque<T>,
    capacity: usize,
    producer_done: bool,
    aborted: bool,
    active_workers: usize,
}

struct BoundedJobQueue<T> {
    inner: Arc<(Mutex<JobQueueState<T>>, Condvar)>,
}

impl<T> Clone for BoundedJobQueue<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

struct WorkerGuard<T> {
    queue: BoundedJobQueue<T>,
    exited_cleanly: bool,
}

impl<T> WorkerGuard<T> {
    fn mark_clean(&mut self) {
        self.exited_cleanly = true;
    }
}

impl<T> Drop for WorkerGuard<T> {
    fn drop(&mut self) {
        self.queue.on_worker_exit(self.exited_cleanly);
    }
}

impl<T> BoundedJobQueue<T> {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Arc::new((
                Mutex::new(JobQueueState {
                    items: VecDeque::with_capacity(cap),
                    capacity: cap,
                    producer_done: false,
                    aborted: false,
                    active_workers: 0,
                }),
                Condvar::new(),
            )),
        }
    }

    fn enter_worker(&self) -> WorkerGuard<T> {
        let (lock, _) = &*self.inner;
        if let Ok(mut guard) = lock.lock() {
            guard.active_workers = guard.active_workers.saturating_add(1);
        }
        WorkerGuard {
            queue: self.clone(),
            exited_cleanly: false,
        }
    }

    fn on_worker_exit(&self, exited_cleanly: bool) {
        let (lock, cvar) = &*self.inner;
        if let Ok(mut guard) = lock.lock() {
            guard.active_workers = guard.active_workers.saturating_sub(1);
            if !exited_cleanly || (!guard.producer_done && guard.active_workers == 0) {
                guard.aborted = true;
                guard.items.clear();
            }
            cvar.notify_all();
        } else {
            cvar.notify_all();
        }
    }

    fn push(&self, job: T, cancel: Option<&AtomicBool>) -> Result<(), QueuePushError> {
        let (lock, cvar) = &*self.inner;
        let mut guard = lock.lock().map_err(|_| QueuePushError::Poisoned)?;
        loop {
            if is_cancelled(cancel) {
                guard.aborted = true;
                guard.items.clear();
                cvar.notify_all();
                return Err(QueuePushError::Cancelled);
            }
            if guard.aborted || guard.active_workers == 0 {
                guard.aborted = true;
                guard.items.clear();
                cvar.notify_all();
                return Err(QueuePushError::Aborted);
            }
            if guard.items.len() < guard.capacity {
                guard.items.push_back(job);
                cvar.notify_all();
                return Ok(());
            }
            let (next_guard, _) = cvar
                .wait_timeout(guard, QUEUE_WAIT_POLL)
                .map_err(|_| QueuePushError::Poisoned)?;
            guard = next_guard;
        }
    }

    fn pop(&self, cancel: Option<&AtomicBool>) -> QueuePop<T> {
        let (lock, cvar) = &*self.inner;
        let Ok(mut guard) = lock.lock() else {
            return QueuePop::Aborted;
        };
        loop {
            if is_cancelled(cancel) {
                guard.aborted = true;
                guard.items.clear();
                cvar.notify_all();
                return QueuePop::Aborted;
            }
            if guard.aborted {
                return QueuePop::Aborted;
            }
            if let Some(job) = guard.items.pop_front() {
                cvar.notify_all();
                return QueuePop::Job(job);
            }
            if guard.producer_done {
                return QueuePop::Done;
            }
            let Ok((next_guard, _)) = cvar.wait_timeout(guard, QUEUE_WAIT_POLL) else {
                return QueuePop::Aborted;
            };
            guard = next_guard;
        }
    }

    fn finish_producer(&self) {
        let (lock, cvar) = &*self.inner;
        if let Ok(mut guard) = lock.lock() {
            guard.producer_done = true;
            cvar.notify_all();
        } else {
            cvar.notify_all();
        }
    }

    fn abort(&self) {
        let (lock, cvar) = &*self.inner;
        if let Ok(mut guard) = lock.lock() {
            guard.aborted = true;
            guard.items.clear();
            cvar.notify_all();
        } else {
            cvar.notify_all();
        }
    }

    fn is_aborted(&self) -> bool {
        let (lock, _) = &*self.inner;
        lock.lock().is_ok_and(|g| g.aborted)
    }
}

struct V1Job {
    piece_idx: usize,
    data: Vec<u8>,
}

fn hash_v1_layout(
    files: &[DiscoveredFile],
    piece_length: u32,
    workers: usize,
    yield_between_pieces: bool,
    cancel: Option<&AtomicBool>,
    progress: &HashProgressState<'_>,
) -> Result<HashedPayload, CreateTorrentError> {
    let pl_usize = usize::try_from(piece_length).unwrap_or(MIN_PIECE_LENGTH as usize);
    if workers <= 1 {
        return hash_v1_inline(files, pl_usize, yield_between_pieces, cancel, progress);
    }

    let queue = BoundedJobQueue::<V1Job>::new(workers.saturating_mul(2));
    let (res_tx, res_rx) = mpsc::channel::<(usize, [u8; 20])>();
    let first_err: Mutex<Option<CreateTorrentError>> = Mutex::new(None);

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        let mut spawn_failed = false;
        for worker_idx in 0..workers {
            let queue_w = queue.clone();
            let mut worker_guard = queue_w.enter_worker();
            let res_tx_w = res_tx.clone();
            let handle = std::thread::Builder::new()
                .name(format!("bt-create-hash-{worker_idx}"))
                .spawn_scoped(scope, move || {
                    let mut done_here = 0_usize;
                    loop {
                        match queue_w.pop(cancel) {
                            QueuePop::Job(job) => {
                                let len = u64::try_from(job.data.len()).unwrap_or(0);
                                let digest: [u8; 20] = Sha1::digest(&job.data).into();
                                if res_tx_w.send((job.piece_idx, digest)).is_err() {
                                    break;
                                }
                                progress.record_piece(len);
                                done_here = done_here.saturating_add(1);
                                if yield_between_pieces
                                    && done_here.rem_euclid(YIELD_EVERY_N_PIECES) == 0
                                {
                                    std::thread::yield_now();
                                }
                            }
                            QueuePop::Done => {
                                worker_guard.mark_clean();
                                break;
                            }
                            QueuePop::Aborted => {
                                break;
                            }
                        }
                    }
                });
            match handle {
                Ok(h) => handles.push(h),
                Err(e) => {
                    spawn_failed = true;
                    record_err(&first_err, CreateTorrentError::Io(e));
                    break;
                }
            }
        }
        drop(res_tx);

        if handles.is_empty() || spawn_failed {
            queue.abort();
        } else {
            match stream_v1_chunks(files, pl_usize, cancel, &queue) {
                Ok(()) => queue.finish_producer(),
                Err(QueueStreamError::Torrent(e)) => {
                    queue.abort();
                    record_err(&first_err, e);
                }
                Err(QueueStreamError::WorkerAborted) => {
                    queue.abort();
                }
            }
        }

        for h in handles {
            if h.join().is_err() {
                record_err(
                    &first_err,
                    CreateTorrentError::InvalidOption("hash worker thread panicked".to_owned()),
                );
            }
        }
    });

    if let Ok(mut guard) = first_err.lock()
        && let Some(err) = guard.take()
    {
        return Err(err);
    }
    if is_cancelled(cancel) {
        return Err(CreateTorrentError::Cancelled);
    }
    if queue.is_aborted() {
        return Err(CreateTorrentError::InvalidOption(
            "hash worker exited unexpectedly before completion".to_owned(),
        ));
    }

    let mut pairs: Vec<(usize, [u8; 20])> = res_rx.into_iter().collect();
    pairs.sort_by_key(|(idx, _)| *idx);
    let v1_pieces = pairs.into_iter().map(|(_, h)| h).collect();

    Ok(HashedPayload {
        v1_pieces,
        v2_file_roots: Vec::new(),
        piece_layers: BTreeMap::new(),
    })
}

fn stream_v1_chunks(
    files: &[DiscoveredFile],
    pl_usize: usize,
    cancel: Option<&AtomicBool>,
    queue: &BoundedJobQueue<V1Job>,
) -> Result<(), QueueStreamError> {
    let mut piece_idx = 0_usize;
    let mut cur = Vec::with_capacity(pl_usize);

    for f in files {
        if f.length == 0 {
            continue;
        }
        let mut file = open_discovered_regular_file(f)?;
        let mut remaining_file = f.length;
        while remaining_file > 0 {
            if is_cancelled(cancel) {
                return Err(QueueStreamError::Torrent(CreateTorrentError::Cancelled));
            }
            let space = pl_usize.saturating_sub(cur.len());
            let want = usize::try_from(remaining_file.min(u64::try_from(space).unwrap_or(0)))
                .unwrap_or(space);
            let old_len = cur.len();
            cur.resize(old_len.saturating_add(want), 0);
            let Some(slice) = cur.get_mut(old_len..) else {
                return Err(QueueStreamError::Torrent(
                    CreateTorrentError::InvalidOption("buffer slice overflow".to_owned()),
                ));
            };
            file.read_exact(slice)?;
            remaining_file = remaining_file.saturating_sub(u64::try_from(want).unwrap_or(0));

            if cur.len() == pl_usize {
                let full_piece = std::mem::replace(&mut cur, Vec::with_capacity(pl_usize));
                queue.push(
                    V1Job {
                        piece_idx,
                        data: full_piece,
                    },
                    cancel,
                )?;
                piece_idx = piece_idx.saturating_add(1);
            }
        }
    }

    if !cur.is_empty() {
        queue.push(
            V1Job {
                piece_idx,
                data: cur,
            },
            cancel,
        )?;
    }
    Ok(())
}

fn hash_v1_inline(
    files: &[DiscoveredFile],
    pl_usize: usize,
    yield_between_pieces: bool,
    cancel: Option<&AtomicBool>,
    progress: &HashProgressState<'_>,
) -> Result<HashedPayload, CreateTorrentError> {
    let mut hashes = Vec::new();
    let mut hasher = Sha1::new();
    let mut filled = 0_usize;
    let mut buf = vec![0_u8; MERKLE_BLOCK_SIZE.min(pl_usize)];

    for f in files {
        if f.length == 0 {
            continue;
        }
        let mut file = open_discovered_regular_file(f)?;
        let mut remaining_file = f.length;
        while remaining_file > 0 {
            if is_cancelled(cancel) {
                return Err(CreateTorrentError::Cancelled);
            }
            let space = pl_usize.saturating_sub(filled);
            let step = space.min(buf.len());
            let want = usize::try_from(remaining_file.min(u64::try_from(step).unwrap_or(0)))
                .unwrap_or(step);
            let Some(slice) = buf.get_mut(..want) else {
                break;
            };
            file.read_exact(slice)?;
            hasher.update(slice);
            filled = filled.saturating_add(want);
            remaining_file = remaining_file.saturating_sub(u64::try_from(want).unwrap_or(0));

            if filled == pl_usize {
                hashes.push(hasher.finalize_reset().into());
                progress.record_piece(u64::try_from(filled).unwrap_or(0));
                filled = 0;
                if yield_between_pieces && hashes.len().rem_euclid(YIELD_EVERY_N_PIECES) == 0 {
                    std::thread::yield_now();
                }
            }
        }
    }

    if filled > 0 {
        hashes.push(hasher.finalize().into());
        progress.record_piece(u64::try_from(filled).unwrap_or(0));
    }

    Ok(HashedPayload {
        v1_pieces: hashes,
        v2_file_roots: Vec::new(),
        piece_layers: BTreeMap::new(),
    })
}

fn sha1_piece_with_zero_pad(data: &[u8], pad_bytes: usize) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    let mut rem = pad_bytes;
    while rem > 0 {
        let step = rem.min(ZERO_PAD_BUF.len());
        if let Some(z) = ZERO_PAD_BUF.get(..step) {
            hasher.update(z);
        }
        rem = rem.saturating_sub(step);
    }
    hasher.finalize().into()
}

fn v2_piece_layer_node(data: &[u8], blocks_per_piece: usize) -> Option<[u8; 32]> {
    let mut leaves: Vec<[u8; 32]> = data.chunks(MERKLE_BLOCK_SIZE).map(sha256).collect();
    leaves.resize(blocks_per_piece, [0_u8; 32]);
    merkle_root_from_nodes(&leaves, [0_u8; 32])
}

struct V2PieceJob {
    piece_idx: usize,
    data: Vec<u8>,
    v1_zero_pad: usize,
}

struct V2PieceResult {
    piece_idx: usize,
    v2_node: [u8; 32],
    v1_hash: Option<[u8; 20]>,
}

struct V2ResultState {
    items: Vec<V2PieceResult>,
    aborted: bool,
}

struct V2ResultSink {
    inner: Arc<(Mutex<V2ResultState>, Condvar)>,
}

impl Clone for V2ResultSink {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl V2ResultSink {
    fn new() -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(V2ResultState {
                    items: Vec::new(),
                    aborted: false,
                }),
                Condvar::new(),
            )),
        }
    }

    fn push(&self, item: V2PieceResult) -> bool {
        let (lock, cvar) = &*self.inner;
        let Ok(mut guard) = lock.lock() else {
            return false;
        };
        if guard.aborted {
            return false;
        }
        guard.items.push(item);
        cvar.notify_all();
        true
    }

    fn abort(&self) {
        let (lock, cvar) = &*self.inner;
        if let Ok(mut guard) = lock.lock() {
            guard.aborted = true;
            guard.items.clear();
            cvar.notify_all();
        } else {
            cvar.notify_all();
        }
    }

    fn take_exact(
        &self,
        expected: usize,
        cancel: Option<&AtomicBool>,
        queue: &BoundedJobQueue<V2PieceJob>,
    ) -> Result<Vec<V2PieceResult>, QueueStreamError> {
        let (lock, cvar) = &*self.inner;
        let mut guard = lock.lock().map_err(|_| {
            QueueStreamError::Torrent(CreateTorrentError::InvalidOption(
                "v2 result sink mutex poisoned".to_owned(),
            ))
        })?;
        loop {
            if is_cancelled(cancel) {
                guard.aborted = true;
                guard.items.clear();
                return Err(QueueStreamError::Torrent(CreateTorrentError::Cancelled));
            }
            if guard.aborted || queue.is_aborted() {
                guard.aborted = true;
                guard.items.clear();
                return Err(QueueStreamError::WorkerAborted);
            }
            if guard.items.len() >= expected {
                let mut batch = std::mem::take(&mut guard.items);
                batch.sort_by_key(|r| r.piece_idx);
                return Ok(batch);
            }
            let (next_guard, _) = cvar.wait_timeout(guard, QUEUE_WAIT_POLL).map_err(|_| {
                QueueStreamError::Torrent(CreateTorrentError::InvalidOption(
                    "v2 result sink mutex poisoned".to_owned(),
                ))
            })?;
            guard = next_guard;
        }
    }
}

struct V2WorkerExitGuard {
    results: V2ResultSink,
    exited_cleanly: bool,
}

impl V2WorkerExitGuard {
    fn mark_clean(&mut self) {
        self.exited_cleanly = true;
    }
}

impl Drop for V2WorkerExitGuard {
    fn drop(&mut self) {
        if !self.exited_cleanly {
            self.results.abort();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_v2_worker<'scope, 'env>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    worker_idx: usize,
    queue: &BoundedJobQueue<V2PieceJob>,
    results: &V2ResultSink,
    blocks_per_piece: usize,
    want_v1: bool,
    yield_between_pieces: bool,
    cancel: Option<&'env AtomicBool>,
    progress: &'env HashProgressState<'env>,
    first_err: &'env Mutex<Option<CreateTorrentError>>,
) -> Result<std::thread::ScopedJoinHandle<'scope, ()>, std::io::Error> {
    let queue_w = queue.clone();
    let results_w = results.clone();
    let mut res_exit_guard = V2WorkerExitGuard {
        results: results.clone(),
        exited_cleanly: false,
    };
    let mut worker_guard = queue_w.enter_worker();
    std::thread::Builder::new()
        .name(format!("bt-create-v2-{worker_idx}"))
        .spawn_scoped(scope, move || {
            let mut done_here = 0_usize;
            loop {
                match queue_w.pop(cancel) {
                    QueuePop::Job(job) => {
                        let Some(v2_node) = v2_piece_layer_node(&job.data, blocks_per_piece) else {
                            record_err(
                                first_err,
                                CreateTorrentError::InvalidOption(
                                    "failed to hash v2 piece node".to_owned(),
                                ),
                            );
                            break;
                        };
                        let v1_hash =
                            want_v1.then(|| sha1_piece_with_zero_pad(&job.data, job.v1_zero_pad));
                        let len = u64::try_from(job.data.len()).unwrap_or(0);
                        if !results_w.push(V2PieceResult {
                            piece_idx: job.piece_idx,
                            v2_node,
                            v1_hash,
                        }) {
                            break;
                        }
                        progress.record_piece(len);
                        done_here = done_here.saturating_add(1);
                        if yield_between_pieces && done_here.rem_euclid(YIELD_EVERY_N_PIECES) == 0 {
                            std::thread::yield_now();
                        }
                    }
                    QueuePop::Done => {
                        worker_guard.mark_clean();
                        res_exit_guard.mark_clean();
                        break;
                    }
                    QueuePop::Aborted => {
                        break;
                    }
                }
            }
        })
}

fn stream_v2_file_chunks(
    f: &DiscoveredFile,
    pl_usize: usize,
    want_v1: bool,
    is_last_non_empty: bool,
    cancel: Option<&AtomicBool>,
    queue: &BoundedJobQueue<V2PieceJob>,
) -> Result<(), QueueStreamError> {
    let mut file = open_discovered_regular_file(f)?;
    let mut remaining = f.length;
    let mut piece_idx = 0_usize;
    while remaining > 0 {
        if is_cancelled(cancel) {
            return Err(QueueStreamError::Torrent(CreateTorrentError::Cancelled));
        }
        let want = usize::try_from(remaining.min(u64::try_from(pl_usize).unwrap_or(u64::MAX)))
            .unwrap_or(pl_usize);
        let mut data = vec![0_u8; want];
        file.read_exact(&mut data)?;
        remaining = remaining.saturating_sub(u64::try_from(want).unwrap_or(0));
        let v1_zero_pad = if want_v1 && remaining == 0 && !is_last_non_empty {
            pl_usize.saturating_sub(want)
        } else {
            0
        };
        queue.push(
            V2PieceJob {
                piece_idx,
                data,
                v1_zero_pad,
            },
            cancel,
        )?;
        piece_idx = piece_idx.saturating_add(1);
    }
    Ok(())
}

fn hash_v2_or_hybrid_layout(
    version: TorrentVersion,
    files: &[DiscoveredFile],
    piece_length: u32,
    workers: usize,
    yield_between_pieces: bool,
    cancel: Option<&AtomicBool>,
    progress: &HashProgressState<'_>,
) -> Result<HashedPayload, CreateTorrentError> {
    hash_v2_or_hybrid_layout_tracked(
        version,
        files,
        piece_length,
        workers,
        yield_between_pieces,
        cancel,
        progress,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn hash_v2_or_hybrid_layout_tracked(
    version: TorrentVersion,
    files: &[DiscoveredFile],
    piece_length: u32,
    workers: usize,
    yield_between_pieces: bool,
    cancel: Option<&AtomicBool>,
    progress: &HashProgressState<'_>,
    spawned_threads_out: Option<&mut usize>,
) -> Result<HashedPayload, CreateTorrentError> {
    let pl_u64 = u64::from(piece_length);
    let pl_usize = usize::try_from(piece_length).unwrap_or(MIN_PIECE_LENGTH as usize);
    let blocks_per_piece_usize = pl_usize / MERKLE_BLOCK_SIZE;
    let blocks_per_piece_u32 = u32::try_from(blocks_per_piece_usize).unwrap_or(1);
    let want_v1 = version == TorrentVersion::Hybrid;

    let last_non_empty_idx = files.iter().rposition(|f| f.length > 0);
    let mut v1_pieces = Vec::new();
    let mut v2_file_roots = Vec::with_capacity(files.len());
    let mut piece_layers: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();

    let total_multi_pieces: usize =
        files
            .iter()
            .filter(|f| f.length > pl_u64)
            .fold(0_usize, |acc, f| {
                let pieces = usize::try_from(f.length.div_ceil(pl_u64)).unwrap_or(usize::MAX);
                acc.saturating_add(pieces)
            });

    if workers <= 1 || total_multi_pieces == 0 {
        if let Some(out) = spawned_threads_out {
            *out = 0;
        }
        for (idx, f) in files.iter().enumerate() {
            if is_cancelled(cancel) {
                return Err(CreateTorrentError::Cancelled);
            }
            if f.length == 0 {
                v2_file_roots.push(None);
                continue;
            }

            let is_last_non_empty = last_non_empty_idx == Some(idx);

            if f.length <= pl_u64 {
                let root = hash_v2_single_piece_file(
                    f,
                    pl_usize,
                    want_v1,
                    is_last_non_empty,
                    yield_between_pieces,
                    progress,
                    &mut v1_pieces,
                )?;
                v2_file_roots.push(Some(root));
                continue;
            }

            let num_file_pieces = usize::try_from(f.length.div_ceil(pl_u64)).unwrap_or(usize::MAX);
            let layer_hashes = hash_multi_piece_file_inline(
                f,
                pl_usize,
                blocks_per_piece_usize,
                want_v1,
                is_last_non_empty,
                num_file_pieces,
                yield_between_pieces,
                cancel,
                progress,
                &mut v1_pieces,
            )?;

            let root = merkle_root_from_piece_layer(&layer_hashes, blocks_per_piece_u32)
                .ok_or_else(|| {
                    CreateTorrentError::InvalidOption(
                        "failed to compute piece layer root".to_owned(),
                    )
                })?;
            piece_layers.insert(root, layer_hashes);
            v2_file_roots.push(Some(root));
        }

        return Ok(HashedPayload {
            v1_pieces,
            v2_file_roots,
            piece_layers,
        });
    }

    let eff_workers = workers.min(total_multi_pieces).max(1);
    let queue = BoundedJobQueue::<V2PieceJob>::new(eff_workers.saturating_mul(2));
    let results = V2ResultSink::new();
    let first_err: Mutex<Option<CreateTorrentError>> = Mutex::new(None);
    let mut spawned_count = 0_usize;

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(eff_workers);
        let mut spawn_failed = false;
        for worker_idx in 0..eff_workers {
            match spawn_v2_worker(
                scope,
                worker_idx,
                &queue,
                &results,
                blocks_per_piece_usize,
                want_v1,
                yield_between_pieces,
                cancel,
                progress,
                &first_err,
            ) {
                Ok(h) => handles.push(h),
                Err(e) => {
                    spawn_failed = true;
                    record_err(&first_err, CreateTorrentError::Io(e));
                    break;
                }
            }
        }
        spawned_count = handles.len();

        if handles.is_empty() || spawn_failed {
            queue.abort();
            results.abort();
        } else {
            let mut loop_aborted = false;
            for (idx, f) in files.iter().enumerate() {
                if is_cancelled(cancel) {
                    record_err(&first_err, CreateTorrentError::Cancelled);
                    loop_aborted = true;
                    break;
                }
                if f.length == 0 {
                    v2_file_roots.push(None);
                    continue;
                }

                let is_last_non_empty = last_non_empty_idx == Some(idx);

                if f.length <= pl_u64 {
                    match hash_v2_single_piece_file(
                        f,
                        pl_usize,
                        want_v1,
                        is_last_non_empty,
                        yield_between_pieces,
                        progress,
                        &mut v1_pieces,
                    ) {
                        Ok(root) => {
                            v2_file_roots.push(Some(root));
                            continue;
                        }
                        Err(e) => {
                            record_err(&first_err, e);
                            loop_aborted = true;
                            break;
                        }
                    }
                }

                let num_file_pieces =
                    usize::try_from(f.length.div_ceil(pl_u64)).unwrap_or(usize::MAX);
                if let Err(err) =
                    stream_v2_file_chunks(f, pl_usize, want_v1, is_last_non_empty, cancel, &queue)
                {
                    if let QueueStreamError::Torrent(e) = err {
                        record_err(&first_err, e);
                    }
                    loop_aborted = true;
                    break;
                }

                let batch = match results.take_exact(num_file_pieces, cancel, &queue) {
                    Ok(b) => b,
                    Err(QueueStreamError::Torrent(e)) => {
                        record_err(&first_err, e);
                        loop_aborted = true;
                        break;
                    }
                    Err(QueueStreamError::WorkerAborted) => {
                        loop_aborted = true;
                        break;
                    }
                };

                let mut layer_hashes = Vec::with_capacity(batch.len());
                for r in batch {
                    layer_hashes.push(r.v2_node);
                    if let Some(h1) = r.v1_hash {
                        v1_pieces.push(h1);
                    }
                }

                let Some(root) = merkle_root_from_piece_layer(&layer_hashes, blocks_per_piece_u32)
                else {
                    record_err(
                        &first_err,
                        CreateTorrentError::InvalidOption(
                            "failed to compute piece layer root".to_owned(),
                        ),
                    );
                    loop_aborted = true;
                    break;
                };
                piece_layers.insert(root, layer_hashes);
                v2_file_roots.push(Some(root));
            }

            if loop_aborted {
                queue.abort();
                results.abort();
            } else {
                queue.finish_producer();
            }
        }

        for h in handles {
            if h.join().is_err() {
                record_err(
                    &first_err,
                    CreateTorrentError::InvalidOption("hash worker thread panicked".to_owned()),
                );
            }
        }
    });

    if let Some(out) = spawned_threads_out {
        *out = spawned_count;
    }

    if let Ok(mut guard) = first_err.lock()
        && let Some(err) = guard.take()
    {
        return Err(err);
    }
    if is_cancelled(cancel) {
        return Err(CreateTorrentError::Cancelled);
    }
    if queue.is_aborted() {
        return Err(CreateTorrentError::InvalidOption(
            "hash worker exited unexpectedly before completion".to_owned(),
        ));
    }

    Ok(HashedPayload {
        v1_pieces,
        v2_file_roots,
        piece_layers,
    })
}

fn hash_v2_single_piece_file(
    f: &DiscoveredFile,
    pl_usize: usize,
    want_v1: bool,
    is_last_non_empty: bool,
    yield_between_pieces: bool,
    progress: &HashProgressState<'_>,
    v1_pieces: &mut Vec<[u8; 20]>,
) -> Result<[u8; 32], CreateTorrentError> {
    let len_usize = usize::try_from(f.length).map_err(|_| {
        CreateTorrentError::InvalidOption("single-piece file length overflow".to_owned())
    })?;
    let mut buf = vec![0_u8; len_usize];
    let mut file = open_discovered_regular_file(f)?;
    file.read_exact(&mut buf)?;

    let root = merkle_root_from_file_bytes(&buf).ok_or_else(|| {
        CreateTorrentError::InvalidOption("failed to compute file merkle root".to_owned())
    })?;

    if want_v1 {
        let pad = if !is_last_non_empty {
            pl_usize.saturating_sub(len_usize)
        } else {
            0
        };
        v1_pieces.push(sha1_piece_with_zero_pad(&buf, pad));
    }
    progress.record_piece(f.length);
    if yield_between_pieces {
        std::thread::yield_now();
    }
    Ok(root)
}

#[allow(clippy::too_many_arguments)]
fn hash_multi_piece_file_inline(
    f: &DiscoveredFile,
    pl_usize: usize,
    blocks_per_piece: usize,
    want_v1: bool,
    is_last_non_empty: bool,
    num_file_pieces: usize,
    yield_between_pieces: bool,
    cancel: Option<&AtomicBool>,
    progress: &HashProgressState<'_>,
    v1_out: &mut Vec<[u8; 20]>,
) -> Result<Vec<[u8; 32]>, CreateTorrentError> {
    let mut file = open_discovered_regular_file(f)?;
    let mut remaining = f.length;
    let mut piece_idx = 0_usize;
    let mut layer = Vec::with_capacity(num_file_pieces);
    let mut buf = vec![0_u8; pl_usize];

    while remaining > 0 {
        if is_cancelled(cancel) {
            return Err(CreateTorrentError::Cancelled);
        }
        let want = usize::try_from(remaining.min(u64::try_from(pl_usize).unwrap_or(u64::MAX)))
            .unwrap_or(pl_usize);
        let Some(slice) = buf.get_mut(..want) else {
            break;
        };
        file.read_exact(slice)?;
        remaining = remaining.saturating_sub(u64::try_from(want).unwrap_or(0));

        let node = v2_piece_layer_node(slice, blocks_per_piece).ok_or_else(|| {
            CreateTorrentError::InvalidOption("failed to hash v2 piece node".to_owned())
        })?;
        layer.push(node);

        if want_v1 {
            let pad = if remaining == 0 && !is_last_non_empty {
                pl_usize.saturating_sub(want)
            } else {
                0
            };
            v1_out.push(sha1_piece_with_zero_pad(slice, pad));
        }

        progress.record_piece(u64::try_from(want).unwrap_or(0));
        piece_idx = piece_idx.saturating_add(1);
        if yield_between_pieces && piece_idx.rem_euclid(YIELD_EVERY_N_PIECES) == 0 {
            std::thread::yield_now();
        }
    }
    Ok(layer)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn hash_multi_piece_file_parallel(
    f: &DiscoveredFile,
    pl_usize: usize,
    blocks_per_piece: usize,
    want_v1: bool,
    is_last_non_empty: bool,
    num_file_pieces: usize,
    workers: usize,
    yield_between_pieces: bool,
    cancel: Option<&AtomicBool>,
    progress: &HashProgressState<'_>,
    v1_out: &mut Vec<[u8; 20]>,
) -> Result<Vec<[u8; 32]>, CreateTorrentError> {
    let eff_workers = workers.min(num_file_pieces).max(1);
    let queue = BoundedJobQueue::<V2PieceJob>::new(eff_workers.saturating_mul(2));
    let results = V2ResultSink::new();
    let first_err: Mutex<Option<CreateTorrentError>> = Mutex::new(None);
    let mut batch_res: Option<Vec<V2PieceResult>> = None;

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(eff_workers);
        let mut spawn_failed = false;
        for worker_idx in 0..eff_workers {
            match spawn_v2_worker(
                scope,
                worker_idx,
                &queue,
                &results,
                blocks_per_piece,
                want_v1,
                yield_between_pieces,
                cancel,
                progress,
                &first_err,
            ) {
                Ok(h) => handles.push(h),
                Err(e) => {
                    spawn_failed = true;
                    record_err(&first_err, CreateTorrentError::Io(e));
                    break;
                }
            }
        }

        if handles.is_empty() || spawn_failed {
            queue.abort();
            results.abort();
        } else {
            match stream_v2_file_chunks(f, pl_usize, want_v1, is_last_non_empty, cancel, &queue) {
                Ok(()) => match results.take_exact(num_file_pieces, cancel, &queue) {
                    Ok(b) => {
                        batch_res = Some(b);
                        queue.finish_producer();
                    }
                    Err(QueueStreamError::Torrent(e)) => {
                        queue.abort();
                        results.abort();
                        record_err(&first_err, e);
                    }
                    Err(QueueStreamError::WorkerAborted) => {
                        queue.abort();
                        results.abort();
                    }
                },
                Err(QueueStreamError::Torrent(e)) => {
                    queue.abort();
                    results.abort();
                    record_err(&first_err, e);
                }
                Err(QueueStreamError::WorkerAborted) => {
                    queue.abort();
                    results.abort();
                }
            }
        }

        for h in handles {
            if h.join().is_err() {
                record_err(
                    &first_err,
                    CreateTorrentError::InvalidOption("hash worker thread panicked".to_owned()),
                );
            }
        }
    });

    if let Ok(mut guard) = first_err.lock()
        && let Some(err) = guard.take()
    {
        return Err(err);
    }
    if is_cancelled(cancel) {
        return Err(CreateTorrentError::Cancelled);
    }
    if queue.is_aborted() {
        return Err(CreateTorrentError::InvalidOption(
            "hash worker exited unexpectedly before completion".to_owned(),
        ));
    }

    let results = batch_res.unwrap_or_default();
    let mut layer = Vec::with_capacity(results.len());
    for r in results {
        layer.push(r.v2_node);
        if let Some(h1) = r.v1_hash {
            v1_out.push(h1);
        }
    }
    Ok(layer)
}

fn record_err(slot: &Mutex<Option<CreateTorrentError>>, err: CreateTorrentError) {
    if let Ok(mut guard) = slot.lock()
        && guard.is_none()
    {
        *guard = Some(err);
    }
}

fn build_bencoded_torrent(
    opts: &ValidatedOptions,
    is_single_file: bool,
    name_raw: &[u8],
    piece_length: u32,
    files: &[DiscoveredFile],
    hashed: HashedPayload,
) -> Result<Vec<u8>, CreateTorrentError> {
    let mut info = BTreeMap::new();
    info.insert(b"name".to_vec(), BencodeValue::Bytes(name_raw.to_vec()));
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_length)),
    );
    if opts.is_private {
        info.insert(b"private".to_vec(), BencodeValue::Int(1));
    }
    if let Some(ref src) = opts.source {
        info.insert(b"source".to_vec(), BencodeValue::from_utf8(src));
    }

    if matches!(opts.version, TorrentVersion::V1 | TorrentVersion::Hybrid) {
        let mut flat_pieces = Vec::with_capacity(hashed.v1_pieces.len().saturating_mul(20));
        for h in &hashed.v1_pieces {
            flat_pieces.extend_from_slice(h);
        }
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(flat_pieces));

        if is_single_file {
            let f = files.first().ok_or(CreateTorrentError::EmptySource)?;
            let len_i64 = i64::try_from(f.length).map_err(|_| {
                CreateTorrentError::InvalidOption("file size exceeds i64::MAX".to_owned())
            })?;
            info.insert(b"length".to_vec(), BencodeValue::Int(len_i64));
        } else {
            let pl_u64 = u64::from(piece_length);
            let last_non_empty_idx = files.iter().rposition(|f| f.length > 0);
            let mut v1_files_bencode = Vec::with_capacity(files.len());
            for (idx, f) in files.iter().enumerate() {
                let len_i64 = i64::try_from(f.length).map_err(|_| {
                    CreateTorrentError::InvalidOption("file size exceeds i64::MAX".to_owned())
                })?;
                let mut f_dict = BTreeMap::new();
                f_dict.insert(b"length".to_vec(), BencodeValue::Int(len_i64));
                f_dict.insert(
                    b"path".to_vec(),
                    BencodeValue::List(
                        f.rel_components
                            .iter()
                            .map(|c| BencodeValue::Bytes(c.clone()))
                            .collect(),
                    ),
                );
                v1_files_bencode.push(BencodeValue::Dict(f_dict));

                if opts.version == TorrentVersion::Hybrid
                    && f.length > 0
                    && last_non_empty_idx != Some(idx)
                {
                    let rem = f.length.rem_euclid(pl_u64);
                    if rem != 0 {
                        let pad_len = pl_u64.saturating_sub(rem);
                        let pad_i64 = i64::try_from(pad_len).map_err(|_| {
                            CreateTorrentError::InvalidOption(
                                "pad size exceeds i64::MAX".to_owned(),
                            )
                        })?;
                        let mut pad_dict = BTreeMap::new();
                        pad_dict.insert(b"attr".to_vec(), BencodeValue::Bytes(b"p".to_vec()));
                        pad_dict.insert(b"length".to_vec(), BencodeValue::Int(pad_i64));
                        pad_dict.insert(
                            b"path".to_vec(),
                            BencodeValue::List(vec![
                                BencodeValue::Bytes(b".pad".to_vec()),
                                BencodeValue::from_utf8(&pad_len.to_string()),
                            ]),
                        );
                        v1_files_bencode.push(BencodeValue::Dict(pad_dict));
                    }
                }
            }
            info.insert(b"files".to_vec(), BencodeValue::List(v1_files_bencode));
        }
    }

    if matches!(opts.version, TorrentVersion::V2 | TorrentVersion::Hybrid) {
        info.insert(b"meta version".to_vec(), BencodeValue::Int(2));
        let mut file_tree: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        for (idx, f) in files.iter().enumerate() {
            let root = hashed.v2_file_roots.get(idx).copied().flatten();
            insert_into_file_tree(&mut file_tree, &f.rel_components, f.length, root)?;
        }
        info.insert(b"file tree".to_vec(), BencodeValue::Dict(file_tree));
    }

    let mut outer = BTreeMap::new();
    outer.insert(b"info".to_vec(), BencodeValue::Dict(info));

    if let Some(first_url) = opts.tracker_tiers.first().and_then(|t| t.first()) {
        outer.insert(b"announce".to_vec(), BencodeValue::from_utf8(first_url));
        if opts.tracker_tiers.len() > 1 || opts.tracker_tiers.first().is_some_and(|t| t.len() > 1) {
            let tiers_val = opts
                .tracker_tiers
                .iter()
                .map(|tier| {
                    BencodeValue::List(tier.iter().map(|u| BencodeValue::from_utf8(u)).collect())
                })
                .collect();
            outer.insert(b"announce-list".to_vec(), BencodeValue::List(tiers_val));
        }
    }

    if opts.web_seeds.len() == 1 {
        if let Some(seed) = opts.web_seeds.first() {
            outer.insert(b"url-list".to_vec(), BencodeValue::from_utf8(seed));
        }
    } else if opts.web_seeds.len() > 1 {
        let seeds_val = opts
            .web_seeds
            .iter()
            .map(|u| BencodeValue::from_utf8(u))
            .collect();
        outer.insert(b"url-list".to_vec(), BencodeValue::List(seeds_val));
    }

    if let Some(ref comment) = opts.comment {
        outer.insert(b"comment".to_vec(), BencodeValue::from_utf8(comment));
    }
    if let Some(ref created_by) = opts.created_by {
        outer.insert(b"created by".to_vec(), BencodeValue::from_utf8(created_by));
    }
    if let Some(ts) = opts.creation_date {
        outer.insert(b"creation date".to_vec(), BencodeValue::Int(ts));
    }

    if matches!(opts.version, TorrentVersion::V2 | TorrentVersion::Hybrid) {
        let mut layers_dict = BTreeMap::new();
        for (root, hashes) in &hashed.piece_layers {
            let mut flat = Vec::with_capacity(hashes.len().saturating_mul(32));
            for h in hashes {
                flat.extend_from_slice(h);
            }
            layers_dict.insert(root.to_vec(), BencodeValue::Bytes(flat));
        }
        outer.insert(b"piece layers".to_vec(), BencodeValue::Dict(layers_dict));
    }

    Ok(bt_bencode::encode_value(&BencodeValue::Dict(outer)))
}

fn insert_into_file_tree(
    root: &mut BTreeMap<Vec<u8>, BencodeValue>,
    rel_components: &[Vec<u8>],
    length: u64,
    pieces_root: Option<[u8; 32]>,
) -> Result<(), CreateTorrentError> {
    let Some((last, parents)) = rel_components.split_last() else {
        return Err(CreateTorrentError::EmptySource);
    };

    let mut cur = root;
    for dir_name in parents {
        let entry = cur
            .entry(dir_name.clone())
            .or_insert_with(|| BencodeValue::Dict(BTreeMap::new()));
        let BencodeValue::Dict(sub) = entry else {
            return Err(CreateTorrentError::InvalidOption(
                "file tree collision between directory and file".to_owned(),
            ));
        };
        cur = sub;
    }

    let len_i64 = i64::try_from(length)
        .map_err(|_| CreateTorrentError::InvalidOption("file size exceeds i64::MAX".to_owned()))?;
    let mut leaf_meta = BTreeMap::new();
    leaf_meta.insert(b"length".to_vec(), BencodeValue::Int(len_i64));
    if let Some(pr) = pieces_root {
        leaf_meta.insert(b"pieces root".to_vec(), BencodeValue::Bytes(pr.to_vec()));
    }
    let mut leaf_wrapper = BTreeMap::new();
    leaf_wrapper.insert(Vec::new(), BencodeValue::Dict(leaf_meta));

    if cur
        .insert(last.clone(), BencodeValue::Dict(leaf_wrapper))
        .is_some()
    {
        return Err(CreateTorrentError::InvalidOption(
            "duplicate file path in file tree".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn must<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("{ctx}: {e}"),
        }
    }

    fn make_temp_dir(tag: &str) -> PathBuf {
        let mut raw = [0_u8; 6];
        let mut dir = std::env::temp_dir();
        if let Ok(t) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            let b = t.as_nanos().to_le_bytes();
            raw.copy_from_slice(b.get(..6).unwrap_or(&[1, 2, 3, 4, 5, 6]));
        }
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        dir.push(format!("bt-creator-{tag}-{hex}"));
        must(std::fs::create_dir_all(&dir), "mkdir");
        dir
    }

    fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut cur = seed;
        for i in 0..len {
            cur = cur
                .wrapping_mul(31)
                .wrapping_add(u8::try_from(i % 251).unwrap_or(1));
            out.push(cur);
        }
        out
    }

    #[test]
    fn recommend_piece_length_and_parse_piece_size() {
        assert_eq!(recommend_piece_length(1_024), MIN_PIECE_LENGTH);
        assert_eq!(recommend_piece_length(16 * 1024 * 1024), MIN_PIECE_LENGTH);
        assert_eq!(recommend_piece_length(1_536 * 16_384 + 1), 32_768);
        assert_eq!(
            recommend_piece_length(100_u64 * 1024 * 1024 * 1024),
            MAX_AUTO_PIECE_LENGTH
        );
        assert_eq!(parse_piece_size_str("256K").ok(), Some(262_144));
        assert_eq!(parse_piece_size_str("2MiB").ok(), Some(2 * 1024 * 1024));
        assert_eq!(parse_piece_size_str("16777216").ok(), Some(16_777_216));
        assert!(parse_piece_size_str("8192").is_err());
        assert!(parse_piece_size_str("24576").is_err());
        assert!(parse_piece_size_str("128M").is_err());
    }

    #[test]
    fn glob_matcher_supports_wildcards_without_backtracking_hangs() {
        assert!(glob_match("*.tmp", "scratch.tmp"));
        assert!(!glob_match("*.tmp", "scratch.tmp.bak"));
        assert!(glob_match("dir/**/secret.*", "dir/a/b/secret.txt"));
        assert!(glob_match("file?.bin", "file7.bin"));
        assert!(!glob_match("file?.bin", "file77.bin"));
        let evil_pat = "*a*a*a*a*a*a*a*a*b";
        let evil_text = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(!glob_match(evil_pat, evil_text));
    }

    #[test]
    fn creates_deterministic_v1_v2_hybrid_torrents_with_exclusions_and_private_source() {
        let root = make_temp_dir("formats");
        let sub = root.join("nested");
        must(std::fs::create_dir_all(&sub), "mkdir nested");
        must(
            std::fs::write(root.join("alpha.bin"), pattern_bytes(40_000, 7)),
            "write alpha",
        );
        must(
            std::fs::write(sub.join("beta.bin"), pattern_bytes(25_000, 19)),
            "write beta",
        );
        must(std::fs::write(sub.join("empty.txt"), b""), "write empty");
        must(
            std::fs::write(root.join("dup.bin"), pattern_bytes(40_000, 7)),
            "write dup",
        );
        must(
            std::fs::write(root.join(".DS_Store"), b"junk"),
            "write dsstore",
        );
        must(
            std::fs::write(sub.join("scratch.tmp"), b"temp"),
            "write tmp",
        );

        for &ver in &[
            TorrentVersion::V1,
            TorrentVersion::V2,
            TorrentVersion::Hybrid,
        ] {
            let opts1 = CreateTorrentOptions {
                version: ver,
                piece_length: Some(16_384),
                is_private: true,
                source: Some("RED".to_owned()),
                tracker_tiers: vec![vec![
                    "https://tracker.example/1234567890abcdef1234567890abcdef/announce".to_owned(),
                ]],
                created_by: None,
                creation_date: None,
                hash_threads: Some(1),
                ..CreateTorrentOptions::default()
            };
            let opts2 = CreateTorrentOptions {
                hash_threads: Some(4),
                ..opts1.clone()
            };

            let c1 = must(create_torrent_from_path(&root, &opts1), "create threads=1");
            let c2 = must(create_torrent_from_path(&root, &opts2), "create threads=4");
            assert_eq!(
                c1.torrent_bytes, c2.torrent_bytes,
                "deterministic across threads"
            );
            assert_eq!(c1.metainfo.version, ver);
            assert!(c1.metainfo.is_private);
            assert_eq!(c1.metainfo.source().as_deref(), Some("RED"));
            assert_eq!(c1.excluded_count, 2);
            assert!(c1.magnet_uri.is_none(), "private torrents omit magnet URI");
            assert!(
                c1.metainfo
                    .real_files()
                    .all(|f| f.rel_path() != ".DS_Store" && !f.rel_path().ends_with("scratch.tmp"))
            );
            assert_eq!(c1.metainfo.real_files().count(), 4);
            if ver == TorrentVersion::V1 {
                assert!(!c1.metainfo.files.iter().any(|f| f.is_pad));
            }
        }

        let single = root.join("alpha.bin");
        let s1 = must(
            create_torrent_from_path(
                &single,
                &CreateTorrentOptions {
                    version: TorrentVersion::Hybrid,
                    piece_length: Some(16_384),
                    is_private: false,
                    ..CreateTorrentOptions::default()
                },
            ),
            "single hybrid",
        );
        assert!(s1.is_single_file);
        assert!(s1.magnet_uri.is_some());
        assert_eq!(s1.metainfo.version, TorrentVersion::Hybrid);

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn skips_symlinks_rejects_empty_and_supports_cancellation() {
        let root = make_temp_dir("sec");
        must(
            std::fs::write(root.join("real.dat"), pattern_bytes(20_000, 3)),
            "write real",
        );

        #[cfg(unix)]
        {
            let secret = root.parent().unwrap_or(&root).join("bt-outside-secret.txt");
            must(
                std::fs::write(&secret, b"TOP_SECRET_OUTSIDE"),
                "write secret",
            );
            let _ = std::os::unix::fs::symlink(&secret, root.join("escape.txt"));
        }

        let created = must(
            create_torrent_from_path(
                &root,
                &CreateTorrentOptions {
                    piece_length: Some(16_384),
                    ..CreateTorrentOptions::default()
                },
            ),
            "create skipping symlink",
        );
        assert_eq!(created.file_count, 1);
        #[cfg(unix)]
        {
            assert_eq!(created.skipped_symlinks, 1);
            let secret = root.parent().unwrap_or(&root).join("bt-outside-secret.txt");
            let _ = std::fs::remove_file(secret);
        }

        let cancel = AtomicBool::new(true);
        let cancelled = create_torrent_from_path_with_hooks(
            &root,
            &CreateTorrentOptions::default(),
            Some(&cancel),
            None,
        );
        assert!(matches!(cancelled, Err(CreateTorrentError::Cancelled)));

        let empty_dir = make_temp_dir("empty");
        must(
            std::fs::write(empty_dir.join("zero.bin"), b""),
            "write zero",
        );
        assert!(matches!(
            create_torrent_from_path(&empty_dir, &CreateTorrentOptions::default()),
            Err(CreateTorrentError::EmptySource)
        ));

        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(empty_dir);
    }

    fn run_with_timeout<T: Send + 'static>(
        timeout: Duration,
        ctx: &str,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        let res = must(rx.recv_timeout(timeout), ctx);
        let _ = handle.join();
        res
    }

    #[test]
    fn mid_stream_cancellation_while_queue_is_full_completes_bounded() {
        let root = make_temp_dir("c4-cancel-full");
        let file_path = root.join("payload.bin");
        let piece_len = MIN_PIECE_LENGTH as usize;
        let total_bytes = piece_len.saturating_mul(32);
        must(
            std::fs::write(&file_path, pattern_bytes(total_bytes, 11)),
            "write payload",
        );

        for &ver in &[TorrentVersion::V1, TorrentVersion::Hybrid] {
            let path_owned = file_path.clone();
            let outcome = run_with_timeout(
                Duration::from_secs(5),
                "mid-stream cancel should not deadlock on full queue",
                move || {
                    let cancel = Arc::new(AtomicBool::new(false));
                    let cancel_cb = Arc::clone(&cancel);
                    let cb = move |_prog: CreateTorrentProgress| {
                        // Hold workers briefly on the first callback so the producer fills the
                        // bounded queue (workers * 2 = 4) and blocks on push before cancel flips.
                        std::thread::sleep(Duration::from_millis(60));
                        cancel_cb.store(true, Ordering::Relaxed);
                    };
                    let opts = CreateTorrentOptions {
                        version: ver,
                        piece_length: Some(MIN_PIECE_LENGTH),
                        hash_threads: Some(2),
                        yield_between_pieces: false,
                        ..CreateTorrentOptions::default()
                    };
                    create_torrent_from_path_with_hooks(
                        &path_owned,
                        &opts,
                        Some(&cancel),
                        Some(&cb),
                    )
                },
            );
            assert!(
                matches!(outcome, Err(CreateTorrentError::Cancelled)),
                "expected Cancelled for {ver:?}, got {outcome:?}"
            );
        }

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn v2_worker_error_while_queue_is_full_aborts_without_deadlock() {
        let root = make_temp_dir("c4-v2-err");
        let file_path = root.join("payload.bin");
        let pl_usize = MIN_PIECE_LENGTH as usize;
        let num_pieces = 32_usize;
        let total_bytes = pl_usize.saturating_mul(num_pieces);
        must(
            std::fs::write(&file_path, pattern_bytes(total_bytes, 23)),
            "write payload",
        );

        let outcome = run_with_timeout(
            Duration::from_secs(5),
            "v2 worker error should abort full queue without deadlock",
            move || {
                let meta = must(std::fs::symlink_metadata(&file_path), "stat payload");
                let df = discovered_file_from_meta(file_path, vec![b"payload.bin".to_vec()], &meta);
                let progress = HashProgressState {
                    pieces_hashed: AtomicU64::new(0),
                    bytes_hashed: AtomicU64::new(0),
                    total_pieces: u64::try_from(num_pieces).unwrap_or(0),
                    total_bytes: df.length,
                    cb: None,
                };
                let mut v1_out = Vec::new();
                // blocks_per_piece = 0 forces v2_piece_layer_node to return None,
                // triggering early worker error exit while the producer pushes 32 pieces into a cap-4 queue.
                hash_multi_piece_file_parallel(
                    &df,
                    pl_usize,
                    0,
                    true,
                    true,
                    num_pieces,
                    2,
                    false,
                    None,
                    &progress,
                    &mut v1_out,
                )
            },
        );
        assert!(
            matches!(
                outcome,
                Err(CreateTorrentError::InvalidOption(ref msg))
                    if msg.contains("failed to hash v2 piece node")
            ),
            "expected v2 piece node error, got {outcome:?}"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn zero_workers_and_early_exit_workers_abort_full_queue_without_deadlock() {
        let root = make_temp_dir("c4-early-exit");
        let file_path = root.join("payload.bin");
        let pl_usize = MIN_PIECE_LENGTH as usize;
        let total_bytes = pl_usize.saturating_mul(32);
        must(
            std::fs::write(&file_path, pattern_bytes(total_bytes, 37)),
            "write payload",
        );
        let meta = must(std::fs::symlink_metadata(&file_path), "stat payload");
        let df = discovered_file_from_meta(file_path, vec![b"payload.bin".to_vec()], &meta);

        // Case 1: Zero workers registered (simulates handles.is_empty()).
        let df_zero = df.clone();
        let zero_res = run_with_timeout(
            Duration::from_secs(5),
            "zero-worker queue push must abort immediately",
            move || {
                let queue = BoundedJobQueue::<V1Job>::new(2);
                stream_v1_chunks(&[df_zero], pl_usize, None, &queue)
            },
        );
        assert!(matches!(zero_res, Err(QueueStreamError::WorkerAborted)));

        // Case 2: Workers exit early without finishing (simulates early error/cancel exit).
        let df_early = df.clone();
        let early_res = run_with_timeout(
            Duration::from_secs(5),
            "early-exiting workers must wake full-queue producer",
            move || {
                let queue = BoundedJobQueue::<V1Job>::new(2);
                let mut guards = Vec::new();
                for _ in 0..2 {
                    let q_w = queue.clone();
                    let g = q_w.enter_worker();
                    guards.push(std::thread::spawn(move || {
                        let _guard = g;
                        let _ = q_w.pop(None);
                        // Exit without calling mark_clean().
                    }));
                }
                let res = stream_v1_chunks(&[df_early], pl_usize, None, &queue);
                for h in guards {
                    let _ = h.join();
                }
                res
            },
        );
        assert!(matches!(early_res, Err(QueueStreamError::WorkerAborted)));

        // Case 3: Worker panics while producer streams into bounded queue.
        let panic_res = run_with_timeout(
            Duration::from_secs(5),
            "panicking worker must wake full-queue producer",
            move || {
                let queue = BoundedJobQueue::<V1Job>::new(2);
                let q_w = queue.clone();
                let g = q_w.enter_worker();
                let h = std::thread::spawn(move || {
                    let _guard = g;
                    let _ = q_w.pop(None);
                    panic!("simulated worker panic");
                });
                let res = stream_v1_chunks(&[df], pl_usize, None, &queue);
                assert!(h.join().is_err());
                res
            },
        );
        assert!(matches!(panic_res, Err(QueueStreamError::WorkerAborted)));

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn created_torrent_strips_passkeyed_trackers_and_web_seeds_from_magnet() {
        let root = make_temp_dir("m17-magnet");
        let file_path = root.join("release.bin");
        must(
            std::fs::write(&file_path, pattern_bytes(16_384, 5)),
            "write release",
        );

        let opts = CreateTorrentOptions {
            version: TorrentVersion::V1,
            piece_length: Some(MIN_PIECE_LENGTH),
            is_private: false,
            tracker_tiers: vec![vec![
                "https://priv.example/announce?passkey=CREATOR_PASSKEY_SECRET".to_owned(),
                "udp://pub.example:6969/announce".to_owned(),
            ]],
            web_seeds: vec![
                "https://cdn.example/public/release.bin".to_owned(),
                "https://cdn.example/priv/release.bin?token=CREATOR_WS_TOKEN".to_owned(),
                "https://cdn.example/priv2/release.bin?auth=CREATOR_WS_AUTH".to_owned(),
            ],
            ..CreateTorrentOptions::default()
        };

        let created = must(
            create_torrent_from_path(&file_path, &opts),
            "create torrent",
        );
        let magnet_uri = match created.magnet_uri {
            Some(uri) => uri,
            None => panic!("public torrent must yield magnet URI"),
        };
        assert!(
            !magnet_uri.contains("CREATOR_PASSKEY_SECRET"),
            "leaked tracker passkey in magnet: {magnet_uri}"
        );
        assert!(
            !magnet_uri.contains("CREATOR_WS_TOKEN"),
            "leaked web-seed token in magnet: {magnet_uri}"
        );
        assert!(
            !magnet_uri.contains("CREATOR_WS_AUTH"),
            "leaked web-seed auth in magnet: {magnet_uri}"
        );
        assert!(magnet_uri.contains("pub.example"));
        assert!(magnet_uri.contains("public%2Frelease.bin"));

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn decode_limits_match_deep_v2_file_tree_and_large_created_torrent() {
        // 1. Deep v2 file tree (depth 70 <= MAX_PATH_DEPTH=100, > default DecodeLimits::max_depth=64).
        let root = make_temp_dir("m20-deep-v2");
        let mut dir = root.clone();
        for _ in 0..69 {
            dir.push("d");
        }
        must(std::fs::create_dir_all(&dir), "mkdir depth 70");
        let leaf = dir.join("leaf.bin");
        must(std::fs::write(&leaf, b"deep-v2-payload"), "write leaf");

        let opts = CreateTorrentOptions {
            version: TorrentVersion::V2,
            piece_length: Some(MIN_PIECE_LENGTH),
            source: Some("DEEP_TAG".to_owned()),
            created_by: None,
            ..CreateTorrentOptions::default()
        };
        let created = must(
            create_torrent_from_path(&root, &opts),
            "create deep v2 torrent",
        );
        assert_eq!(created.metainfo.source().as_deref(), Some("DEEP_TAG"));
        assert_eq!(created.file_count, 1);

        // 2. Large >32 MiB created torrent parses cleanly with creator_decode_limits.
        let num_pieces = 1_700_000_usize;
        let total_len = u64::try_from(num_pieces)
            .unwrap_or(0)
            .saturating_mul(u64::from(MIN_PIECE_LENGTH));
        let validated = must(
            ValidatedOptions::from_raw(&CreateTorrentOptions {
                version: TorrentVersion::V1,
                piece_length: Some(MIN_PIECE_LENGTH),
                source: Some("LARGE_TAG".to_owned()),
                created_by: None,
                ..CreateTorrentOptions::default()
            }),
            "validate opts",
        );
        let files = vec![DiscoveredFile {
            disk_path: leaf,
            rel_components: vec![b"huge.bin".to_vec()],
            length: total_len,
            #[cfg(unix)]
            dev_ino: (0, 0),
        }];
        let hashed = HashedPayload {
            v1_pieces: vec![[0x22_u8; 20]; num_pieces],
            v2_file_roots: Vec::new(),
            piece_layers: BTreeMap::new(),
        };
        let big_bytes = must(
            build_bencoded_torrent(
                &validated,
                true,
                b"huge.bin",
                MIN_PIECE_LENGTH,
                &files,
                hashed,
            ),
            "build huge torrent",
        );
        assert!(big_bytes.len() > bt_bencode::DecodeLimits::default().max_bytes);
        let parsed = must(
            parse_torrent_with_limits(&big_bytes, creator_decode_limits(big_bytes.len())),
            "parse huge created torrent",
        );
        assert_eq!(parsed.source().as_deref(), Some("LARGE_TAG"));

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn toctou_symlink_and_file_replacement_rejected_on_open() {
        let root = make_temp_dir("m20-toctou");
        let target_path = root.join("target.bin");
        let outside_path = root.join("outside_secret.txt");
        must(
            std::fs::write(&target_path, pattern_bytes(16_384, 7)),
            "write target",
        );
        must(
            std::fs::write(&outside_path, vec![b'X'; 16_384]),
            "write outside",
        );

        let orig_meta = must(std::fs::symlink_metadata(&target_path), "stat target");
        let discovered = discovered_file_from_meta(
            target_path.clone(),
            vec![b"target.bin".to_vec()],
            &orig_meta,
        );

        // 1. Replacing discovered file with a different-length file fails.
        must(
            std::fs::write(&target_path, pattern_bytes(8_192, 9)),
            "overwrite shorter",
        );
        assert!(open_discovered_regular_file(&discovered).is_err());

        // 2. Replacing discovered file with a different-inode file of identical length fails on Unix.
        #[cfg(unix)]
        {
            let replacement_path = root.join("target.new_inode.bin");
            must(
                std::fs::write(&replacement_path, pattern_bytes(16_384, 13)),
                "write new inode",
            );
            must(
                std::fs::rename(&replacement_path, &target_path),
                "rename over target",
            );
            assert!(open_discovered_regular_file(&discovered).is_err());
        }

        // 3. Replacing discovered file with a directory fails.
        must(std::fs::remove_file(&target_path), "rm target for dir");
        must(std::fs::create_dir(&target_path), "mkdir in place");
        assert!(open_discovered_regular_file(&discovered).is_err());
        must(std::fs::remove_dir(&target_path), "rmdir");

        // 4. Replacing discovered file with a symlink fails via O_NOFOLLOW / FILE_FLAG_OPEN_REPARSE_POINT.
        #[cfg(unix)]
        {
            must(
                std::os::unix::fs::symlink(&outside_path, &target_path),
                "symlink target",
            );
            assert!(matches!(
                open_discovered_regular_file(&discovered),
                Err(CreateTorrentError::UnsupportedFileType(_))
            ));
            let _ = std::fs::remove_file(&target_path);
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_file(&outside_path, &target_path).is_ok() {
                assert!(matches!(
                    open_discovered_regular_file(&discovered),
                    Err(CreateTorrentError::UnsupportedFileType(_))
                ));
                let _ = std::fs::remove_file(&target_path);
            }
        }

        // 5. End-to-end mid-stream TOCTOU swap between file `a.bin` and `b.bin`.
        let swap_dir = root.join("swap");
        must(std::fs::create_dir_all(&swap_dir), "mkdir swap");
        let a_path = swap_dir.join("a.bin");
        let b_path = swap_dir.join("b.bin");
        must(std::fs::write(&a_path, pattern_bytes(16_384, 1)), "write a");
        must(std::fs::write(&b_path, pattern_bytes(16_384, 2)), "write b");

        let swapped = AtomicBool::new(false);
        let b_for_cb = b_path.clone();
        let out_for_cb = outside_path.clone();
        let cb = move |_prog: CreateTorrentProgress| {
            if !swapped.swap(true, Ordering::SeqCst) {
                let _ = std::fs::remove_file(&b_for_cb);
                #[cfg(unix)]
                {
                    let _ = std::os::unix::fs::symlink(&out_for_cb, &b_for_cb);
                }
                #[cfg(windows)]
                {
                    if std::os::windows::fs::symlink_file(&out_for_cb, &b_for_cb).is_err() {
                        // Fall back to length change when unprivileged symlink creation is disabled.
                        let _ = std::fs::write(&b_for_cb, b"short");
                    }
                }
            }
        };
        let opts = CreateTorrentOptions {
            version: TorrentVersion::V2,
            piece_length: Some(MIN_PIECE_LENGTH),
            hash_threads: Some(1),
            ..CreateTorrentOptions::default()
        };
        let res = create_torrent_from_path_with_hooks(&swap_dir, &opts, None, Some(&cb));
        assert!(res.is_err(), "mid-stream file swap must be rejected");

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn v2_and_hybrid_reuse_single_persistent_worker_pool_across_multi_piece_files() {
        let root = make_temp_dir("l5-persistent-pool");
        let mut files = Vec::new();
        for idx in 0_u8..5 {
            let p = root.join(format!("multi_{idx}.bin"));
            // 3 pieces each (40 KiB > 16 KiB piece_length) plus 1 single-piece file.
            let len = if idx == 2 { 4_096 } else { 40_000 };
            must(
                std::fs::write(&p, pattern_bytes(len, idx.saturating_add(1))),
                "write multi",
            );
            let meta = must(std::fs::symlink_metadata(&p), "stat multi");
            files.push(discovered_file_from_meta(
                p,
                vec![format!("multi_{idx}.bin").into_bytes()],
                &meta,
            ));
        }

        let total_bytes: u64 = files.iter().map(|f| f.length).sum();
        for &ver in &[TorrentVersion::V2, TorrentVersion::Hybrid] {
            let progress_inline = HashProgressState {
                pieces_hashed: AtomicU64::new(0),
                bytes_hashed: AtomicU64::new(0),
                total_pieces: 13,
                total_bytes,
                cb: None,
            };
            let mut inline_spawns = usize::MAX;
            let inline = must(
                hash_v2_or_hybrid_layout_tracked(
                    ver,
                    &files,
                    MIN_PIECE_LENGTH,
                    1,
                    false,
                    None,
                    &progress_inline,
                    Some(&mut inline_spawns),
                ),
                "inline hash",
            );
            assert_eq!(inline_spawns, 0);

            let progress_par = HashProgressState {
                pieces_hashed: AtomicU64::new(0),
                bytes_hashed: AtomicU64::new(0),
                total_pieces: 13,
                total_bytes,
                cb: None,
            };
            let mut par_spawns = 0_usize;
            let parallel = must(
                hash_v2_or_hybrid_layout_tracked(
                    ver,
                    &files,
                    MIN_PIECE_LENGTH,
                    3,
                    false,
                    None,
                    &progress_par,
                    Some(&mut par_spawns),
                ),
                "parallel hash",
            );
            // 4 multi-piece files must share ONE pool of 3 threads (not 4 * 3 = 12).
            assert_eq!(par_spawns, 3);
            assert_eq!(parallel.v1_pieces, inline.v1_pieces);
            assert_eq!(parallel.v2_file_roots, inline.v2_file_roots);
            assert_eq!(parallel.piece_layers, inline.piece_layers);
        }

        let _ = std::fs::remove_dir_all(root);
    }
}
