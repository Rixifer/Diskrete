//! Bounded binary/JSON framing protocol and pure-Rust header-only archive
//! listing inspector for isolated worker subprocesses (`bt-core::worker_proto`).

use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Instant;

use bt_sys::sandbox::{SandboxReport, SandboxRole, SandboxTier};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Strict hard ceiling on a single IPC worker frame (`34 MiB`, accommodating a
/// `32 MiB` `.torrent` payload plus header metadata without heap DoS).
pub const MAX_WORKER_FRAME_BYTES: usize = 34 * 1024 * 1024;

/// Bounded read chunk size so a malformed/hostile frame length never triggers an
/// upfront `frame_len` pre-allocation before bytes arrive on the wire.
const FRAME_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Writes a bounded length-prefixed frame (`[len: u32 BE][payload]`) to `writer`.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_WORKER_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "worker frame payload length {} outside valid 1..={MAX_WORKER_FRAME_BYTES} range",
                payload.len()
            ),
        ));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame length u32 overflow"))?;
    writer.write_all(&len_u32.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Reads a bounded length-prefixed frame (`[len: u32 BE][payload]`) from `reader`.
///
/// Returns `Ok(None)` strictly on a clean 0-byte EOF before the length header.
/// Partial headers, truncated bodies, `0`-length frames, or frames exceeding
/// [`MAX_WORKER_FRAME_BYTES`] fail cleanly without unbounded pre-allocation.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0_u8; 4];
    let mut read_so_far = 0_usize;
    while read_so_far < 4 {
        let Some(dst) = len_buf.get_mut(read_so_far..) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated worker frame length prefix",
                ));
            }
            Ok(n) => read_so_far = read_so_far.saturating_add(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }

    let frame_len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length usize overflow"))?;
    if frame_len == 0 || frame_len > MAX_WORKER_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("worker frame length {frame_len} exceeds strict cap {MAX_WORKER_FRAME_BYTES}"),
        ));
    }

    let mut out = Vec::with_capacity(frame_len.min(FRAME_READ_CHUNK_BYTES));
    let mut chunk = [0_u8; FRAME_READ_CHUNK_BYTES];
    while out.len() < frame_len {
        let remaining = frame_len.saturating_sub(out.len());
        let want = remaining.min(FRAME_READ_CHUNK_BYTES);
        let Some(dst) = chunk.get_mut(..want) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF inside worker frame payload",
                ));
            }
            Ok(n) => {
                if let Some(slice) = dst.get(..n) {
                    out.extend_from_slice(slice);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(Some(out))
}

/// Writes a streaming binary-envelope frame carrying a JSON header alongside a raw binary blob
/// without JSON-encoding or base64-inflating up to `32 MiB` payloads:
/// `[total_len: u32 BE][header_len: u32 BE][header_json][blob]`.
pub fn write_envelope<W: Write, H: Serialize>(
    writer: &mut W,
    header: &H,
    blob: &[u8],
) -> io::Result<()> {
    let header_bytes = serde_json::to_vec(header)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("header encode: {e}")))?;
    if header_bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "envelope header cannot be empty",
        ));
    }
    let total_len = 4_usize
        .checked_add(header_bytes.len())
        .and_then(|n| n.checked_add(blob.len()))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "envelope length overflow"))?;
    if total_len > MAX_WORKER_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("envelope frame length {total_len} exceeds cap {MAX_WORKER_FRAME_BYTES}"),
        ));
    }
    let total_u32 = u32::try_from(total_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "envelope total u32 overflow"))?;
    let header_u32 = u32::try_from(header_bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "envelope header u32 overflow"))?;

    writer.write_all(&total_u32.to_be_bytes())?;
    writer.write_all(&header_u32.to_be_bytes())?;
    writer.write_all(&header_bytes)?;
    if !blob.is_empty() {
        writer.write_all(blob)?;
    }
    writer.flush()
}

/// Reads and decodes a binary-envelope frame `[total_len: u32 BE][header_len: u32 BE][header_json][blob]`.
pub fn read_envelope<R: Read, H: DeserializeOwned>(
    reader: &mut R,
) -> io::Result<Option<(H, Vec<u8>)>> {
    let Some(mut frame) = read_frame(reader)? else {
        return Ok(None);
    };
    let Some(len_slice) = frame.get(..4) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "envelope frame missing 4-byte header length",
        ));
    };
    let len_arr = <[u8; 4]>::try_from(len_slice)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid envelope header len"))?;
    let header_len = usize::try_from(u32::from_be_bytes(len_arr))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "header length overflow"))?;
    let header_end = 4_usize
        .checked_add(header_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "envelope offset overflow"))?;
    if header_len == 0 || header_end > frame.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "envelope header bounds out of frame range",
        ));
    }
    let header_slice = frame.get(4..header_end).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "missing envelope header slice")
    })?;
    let header: H = serde_json::from_slice(header_slice).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid envelope header JSON: {e}"),
        )
    })?;
    let blob = frame.split_off(header_end);
    Ok(Some((header, blob)))
}

/// Serializable wire mirror of [`bt_sys::sandbox::SandboxReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireSandboxReport {
    pub role: String,
    pub tier: String,
    pub landlock_abi: Option<u32>,
    pub seccomp_mode: Option<String>,
    pub job_object_applied: bool,
    pub mitigations_applied: bool,
    pub restricted_token_or_lpac: bool,
    pub seatbelt_applied: bool,
    pub detail: String,
}

impl From<&SandboxReport> for WireSandboxReport {
    fn from(r: &SandboxReport) -> Self {
        Self {
            role: r.role.as_str().to_owned(),
            tier: r.tier.as_str().to_owned(),
            landlock_abi: r.landlock_abi,
            seccomp_mode: r.seccomp_mode.map(str::to_owned),
            job_object_applied: r.job_object_applied,
            mitigations_applied: r.mitigations_applied,
            restricted_token_or_lpac: r.restricted_token_or_lpac,
            seatbelt_applied: r.seatbelt_applied,
            detail: r.detail.clone(),
        }
    }
}

impl WireSandboxReport {
    /// Converts this wire DTO back into [`SandboxReport`], mapping role/tier/seccomp strings safely.
    #[must_use]
    pub fn into_sandbox_report(self, fallback_role: SandboxRole) -> SandboxReport {
        let role = match self.role.as_str() {
            "parser_worker" => SandboxRole::ParserWorker,
            "exec_launcher" => SandboxRole::ExecLauncher,
            "engine" => SandboxRole::Engine,
            "supervisor" => SandboxRole::Supervisor,
            _ => fallback_role,
        };
        let tier = match self.tier.as_str() {
            "enforced" => SandboxTier::Enforced,
            "best_effort" => SandboxTier::BestEffort,
            _ => SandboxTier::Degraded,
        };
        let seccomp_mode = match self.seccomp_mode.as_deref() {
            Some("allowlist") => Some("allowlist"),
            Some("denylist") => Some("denylist"),
            _ => None,
        };
        SandboxReport {
            role,
            tier,
            landlock_abi: self.landlock_abi,
            seccomp_mode,
            job_object_applied: self.job_object_applied,
            mitigations_applied: self.mitigations_applied,
            restricted_token_or_lpac: self.restricted_token_or_lpac,
            seatbelt_applied: self.seatbelt_applied,
            detail: self.detail,
        }
    }
}

// ============================================================================
// Pure-Rust Header-Only Archive Listing Inspector
// ============================================================================

/// Default maximum archive buffer accepted by [`inspect_archive_headers`] (`32 MiB`).
pub const DEFAULT_ARCHIVE_MAX_INPUT_BYTES: usize = 32 * 1024 * 1024;
/// Default maximum number of listed entries before truncation (`4_096`).
pub const DEFAULT_ARCHIVE_MAX_ENTRIES: usize = 4_096;
/// Default maximum nested archive path depth (`4`).
pub const DEFAULT_ARCHIVE_MAX_NESTING_DEPTH: usize = 4;
/// Default maximum declared cumulative uncompressed byte sum (`64 GiB`).
pub const DEFAULT_ARCHIVE_MAX_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Default maximum allowed uncompressed/compressed expansion ratio (`100:1`).
pub const DEFAULT_ARCHIVE_MAX_COMPRESSION_RATIO: u64 = 100;
/// Default serialized listing size budget (`1 MiB`).
pub const DEFAULT_ARCHIVE_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
/// Default wall-clock parse budget (`2_000 ms`).
pub const DEFAULT_ARCHIVE_MAX_ELAPSED_MS: u64 = 2_000;

/// Strict resource and anti-zip-bomb caps for [`inspect_archive_headers`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveInspectLimits {
    pub max_input_bytes: usize,
    pub max_entries: usize,
    pub max_nesting_depth: usize,
    pub max_uncompressed_total_bytes: u64,
    pub max_compression_ratio: u64,
    pub max_output_bytes: usize,
    pub max_elapsed_ms: u64,
}

impl Default for ArchiveInspectLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_ARCHIVE_MAX_INPUT_BYTES,
            max_entries: DEFAULT_ARCHIVE_MAX_ENTRIES,
            max_nesting_depth: DEFAULT_ARCHIVE_MAX_NESTING_DEPTH,
            max_uncompressed_total_bytes: DEFAULT_ARCHIVE_MAX_UNCOMPRESSED_BYTES,
            max_compression_ratio: DEFAULT_ARCHIVE_MAX_COMPRESSION_RATIO,
            max_output_bytes: DEFAULT_ARCHIVE_MAX_OUTPUT_BYTES,
            max_elapsed_ms: DEFAULT_ARCHIVE_MAX_ELAPSED_MS,
        }
    }
}

/// Container format detected by [`inspect_archive_headers`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    Zip,
    Tar,
    SevenZip,
    Rar4,
    Rar5,
    Unknown,
}

/// Metadata extracted strictly from archive headers without decompressing file payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub path: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub is_encrypted: bool,
    pub is_executable_or_script: bool,
    pub has_path_traversal: bool,
    pub is_nested_archive: bool,
}

/// Structured header-only inspection summary for an archive file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveListing {
    pub format: ArchiveFormat,
    pub entries: Vec<ArchiveEntry>,
    pub warnings: Vec<String>,
    pub truncated: bool,
}

/// Errors returned by [`inspect_archive_headers`].
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum ArchiveInspectError {
    #[error("archive input exceeds max_input_bytes cap")]
    InputTooLarge,
    #[error("archive header inspection exceeded time budget")]
    BudgetExceeded,
    #[error("archive rejected as potential decompression bomb (ratio or total size exceeded)")]
    CompressionBomb,
    #[error("archive nesting depth exceeds max_nesting_depth limit")]
    NestingLimitExceeded,
    #[error("malformed archive headers: {0}")]
    MalformedArchive(String),
}

const EXEC_OR_SCRIPT_EXTS: &[&str] = &[
    "exe", "msi", "msp", "msu", "bat", "cmd", "com", "ps1", "psm1", "psd1", "vbs", "vbe", "vb",
    "js", "jse", "ws", "wsf", "wsh", "wsc", "sct", "scr", "pif", "hta", "cpl", "msc", "reg", "lnk",
    "url", "scf", "jar", "dll", "so", "dylib", "sh", "bash", "zsh", "py", "pl", "rb", "appimage",
    "deb", "rpm", "dmg", "pkg", "app",
];

const NESTED_ARCHIVE_EXTS: &[&str] = &[
    "zip", "tar", "tgz", "7z", "rar", "gz", "xz", "bz2", "zst", "iso", "cab",
];

/// Inspects archive headers strictly in memory without writing files or decompressing payloads.
pub fn inspect_archive_headers(
    bytes: &[u8],
    filename_hint: &str,
    limits: &ArchiveInspectLimits,
) -> Result<ArchiveListing, ArchiveInspectError> {
    if bytes.len() > limits.max_input_bytes {
        return Err(ArchiveInspectError::InputTooLarge);
    }

    let started = Instant::now();
    let format = detect_archive_format(bytes, filename_hint);

    match format {
        ArchiveFormat::Zip => parse_zip_headers(bytes, limits, started),
        ArchiveFormat::Tar => parse_tar_headers(bytes, limits, started),
        ArchiveFormat::SevenZip => parse_7z_headers(bytes, limits, started),
        ArchiveFormat::Rar4 => parse_rar4_headers(bytes, limits, started),
        ArchiveFormat::Rar5 => parse_rar5_headers(bytes, limits, started),
        ArchiveFormat::Unknown => Ok(ArchiveListing {
            format: ArchiveFormat::Unknown,
            entries: Vec::new(),
            warnings: vec!["unrecognized archive header format".to_owned()],
            truncated: false,
        }),
    }
}

fn detect_archive_format(bytes: &[u8], filename_hint: &str) -> ArchiveFormat {
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || find_zip_eocd_offset(bytes).is_some()
    {
        return ArchiveFormat::Zip;
    }
    if bytes.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return ArchiveFormat::SevenZip;
    }
    if bytes.starts_with(b"Rar!\x1A\x07\x01\x00") {
        return ArchiveFormat::Rar5;
    }
    if bytes.starts_with(b"Rar!\x1A\x07\x00") {
        return ArchiveFormat::Rar4;
    }
    if is_tar_header_at_zero(bytes, filename_hint) {
        return ArchiveFormat::Tar;
    }
    ArchiveFormat::Unknown
}

fn is_tar_header_at_zero(bytes: &[u8], filename_hint: &str) -> bool {
    if bytes.len() < 512 {
        return false;
    }
    if let Some(magic) = bytes.get(257..262)
        && magic == b"ustar"
    {
        return true;
    }
    filename_hint.to_ascii_lowercase().ends_with(".tar")
        && bytes.get(..512).is_some_and(verify_tar_header_checksum)
}

fn check_elapsed(
    started: Instant,
    limits: &ArchiveInspectLimits,
) -> Result<(), ArchiveInspectError> {
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if elapsed_ms > limits.max_elapsed_ms {
        return Err(ArchiveInspectError::BudgetExceeded);
    }
    Ok(())
}

fn normalized_extension(segment: &str) -> Option<String> {
    let clean = segment.trim_end_matches(['.', ' ', '/', '\\']);
    Path::new(clean)
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
}

fn is_executable_or_script_path(raw: &str) -> bool {
    normalized_extension(raw).is_some_and(|ext| EXEC_OR_SCRIPT_EXTS.contains(&ext.as_str()))
}

fn segment_is_archive(seg: &str) -> bool {
    let lower = seg
        .trim_end_matches(['.', ' ', '/', '\\'])
        .to_ascii_lowercase();
    if [".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"]
        .iter()
        .any(|sfx| lower.ends_with(sfx))
    {
        return true;
    }
    normalized_extension(&lower).is_some_and(|ext| NESTED_ARCHIVE_EXTS.contains(&ext.as_str()))
}

fn nested_archive_depth(raw: &str) -> usize {
    raw.split(['/', '\\'])
        .filter(|seg| !seg.is_empty() && segment_is_archive(seg))
        .count()
}

fn has_path_traversal(raw: &str) -> bool {
    if raw.contains('\0') || raw.starts_with('/') || raw.starts_with('\\') {
        return true;
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        return true;
    }
    raw.split(['/', '\\']).any(|seg| seg == "..")
}

struct ListingAcc<'a> {
    limits: &'a ArchiveInspectLimits,
    started: Instant,
    listing: ArchiveListing,
    total_compressed: u64,
    total_uncompressed: u64,
    estimated_output_bytes: usize,
    warned_traversal: bool,
    warned_exec: bool,
    warned_nested: bool,
}

impl<'a> ListingAcc<'a> {
    fn new(format: ArchiveFormat, limits: &'a ArchiveInspectLimits, started: Instant) -> Self {
        Self {
            limits,
            started,
            listing: ArchiveListing {
                format,
                entries: Vec::new(),
                warnings: Vec::new(),
                truncated: false,
            },
            total_compressed: 0,
            total_uncompressed: 0,
            estimated_output_bytes: 128,
            warned_traversal: false,
            warned_exec: false,
            warned_nested: false,
        }
    }

    fn push_entry(
        &mut self,
        path: String,
        compressed_size: u64,
        uncompressed_size: u64,
        is_dir: bool,
        is_symlink: bool,
        is_encrypted: bool,
    ) -> Result<bool, ArchiveInspectError> {
        check_elapsed(self.started, self.limits)?;

        // Single-entry anti-zip-bomb expansion ratio check.
        if uncompressed_size > 0 && self.limits.max_compression_ratio > 0 {
            let single_bomb = if compressed_size == 0 {
                uncompressed_size >= 64 * 1024
            } else {
                uncompressed_size
                    .checked_div(compressed_size)
                    .is_none_or(|ratio| ratio > self.limits.max_compression_ratio)
            };
            if single_bomb {
                return Err(ArchiveInspectError::CompressionBomb);
            }
        }

        self.total_compressed = self.total_compressed.saturating_add(compressed_size);
        self.total_uncompressed = self
            .total_uncompressed
            .checked_add(uncompressed_size)
            .ok_or(ArchiveInspectError::CompressionBomb)?;
        if self.total_uncompressed > self.limits.max_uncompressed_total_bytes {
            return Err(ArchiveInspectError::CompressionBomb);
        }

        let depth = if is_dir {
            0
        } else {
            nested_archive_depth(&path)
        };
        if depth > self.limits.max_nesting_depth {
            return Err(ArchiveInspectError::NestingLimitExceeded);
        }

        if self.listing.entries.len() >= self.limits.max_entries {
            if !self.listing.truncated {
                self.listing.truncated = true;
                self.listing.warnings.push(format!(
                    "entry listing truncated at max_entries={}",
                    self.limits.max_entries
                ));
            }
            return Ok(false);
        }

        let path_traversal = has_path_traversal(&path);
        let exec_or_script = !is_dir && is_executable_or_script_path(&path);
        let nested_archive = !is_dir && depth > 0;

        if path_traversal && !self.warned_traversal {
            self.warned_traversal = true;
            self.listing.warnings.push(format!(
                "archive contains path-traversal or absolute entry '{path}'"
            ));
        }
        if exec_or_script && !self.warned_exec {
            self.warned_exec = true;
            self.listing.warnings.push(format!(
                "archive contains executable or script entry '{path}'"
            ));
        }
        if nested_archive && !self.warned_nested {
            self.warned_nested = true;
            self.listing
                .warnings
                .push(format!("archive contains nested archive entry '{path}'"));
        }

        let est_entry_bytes = path.len().saturating_add(160);
        let next_est = self.estimated_output_bytes.saturating_add(est_entry_bytes);
        if next_est > self.limits.max_output_bytes {
            if !self.listing.truncated {
                self.listing.truncated = true;
                self.listing.warnings.push(format!(
                    "entry listing truncated at max_output_bytes={}",
                    self.limits.max_output_bytes
                ));
            }
            return Ok(false);
        }
        self.estimated_output_bytes = next_est;

        self.listing.entries.push(ArchiveEntry {
            path,
            compressed_size,
            uncompressed_size,
            is_dir,
            is_symlink,
            is_encrypted,
            is_executable_or_script: exec_or_script,
            has_path_traversal: path_traversal,
            is_nested_archive: nested_archive,
        });
        Ok(true)
    }

    fn finalize(self) -> Result<ArchiveListing, ArchiveInspectError> {
        if self.total_uncompressed >= 1024 * 1024 && self.limits.max_compression_ratio > 0 {
            let denom = self.total_compressed.max(1);
            if self
                .total_uncompressed
                .checked_div(denom)
                .is_none_or(|ratio| ratio > self.limits.max_compression_ratio)
            {
                return Err(ArchiveInspectError::CompressionBomb);
            }
        }
        Ok(self.listing)
    }
}

fn read_le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.saturating_add(2))?;
    <[u8; 2]>::try_from(slice).ok().map(u16::from_le_bytes)
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.saturating_add(4))?;
    <[u8; 4]>::try_from(slice).ok().map(u32::from_le_bytes)
}

fn read_le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.saturating_add(8))?;
    <[u8; 8]>::try_from(slice).ok().map(u64::from_le_bytes)
}

// ============================================================================
// ZIP (EOCD + ZIP64 + Central Directory)
// ============================================================================

fn find_zip_eocd_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 22 {
        return None;
    }
    let min_pos = bytes.len().saturating_sub(22 + 65_535);
    let max_start = bytes.len().saturating_sub(22);
    let mut pos = max_start;
    loop {
        if bytes.get(pos..pos.saturating_add(4)) == Some(b"PK\x05\x06") {
            let comment_len = usize::from(read_le_u16(bytes, pos.saturating_add(20))?);
            if pos.saturating_add(22).saturating_add(comment_len) == bytes.len() {
                return Some(pos);
            }
        }
        if pos == min_pos {
            break;
        }
        pos = pos.saturating_sub(1);
    }
    None
}

fn parse_zip_headers(
    bytes: &[u8],
    limits: &ArchiveInspectLimits,
    started: Instant,
) -> Result<ArchiveListing, ArchiveInspectError> {
    let eocd_pos = find_zip_eocd_offset(bytes).ok_or_else(|| {
        ArchiveInspectError::MalformedArchive(
            "missing ZIP End-of-Central-Directory record".to_owned(),
        )
    })?;

    let mut total_entries = u64::from(read_le_u16(bytes, eocd_pos.saturating_add(10)).ok_or_else(
        || ArchiveInspectError::MalformedArchive("truncated ZIP EOCD entries count".to_owned()),
    )?);
    let mut cd_size = u64::from(read_le_u32(bytes, eocd_pos.saturating_add(12)).ok_or_else(
        || ArchiveInspectError::MalformedArchive("truncated ZIP EOCD CD size".to_owned()),
    )?);
    let mut cd_offset = u64::from(read_le_u32(bytes, eocd_pos.saturating_add(16)).ok_or_else(
        || ArchiveInspectError::MalformedArchive("truncated ZIP EOCD CD offset".to_owned()),
    )?);

    // Check optional ZIP64 EOCD Locator (20 bytes right before EOCD).
    if eocd_pos >= 20 {
        let loc_pos = eocd_pos.saturating_sub(20);
        if bytes.get(loc_pos..loc_pos.saturating_add(4)) == Some(b"PK\x06\x07") {
            let z64_rel = read_le_u64(bytes, loc_pos.saturating_add(8)).ok_or_else(|| {
                ArchiveInspectError::MalformedArchive("truncated ZIP64 EOCD locator".to_owned())
            })?;
            let z64_pos = usize::try_from(z64_rel).map_err(|_| {
                ArchiveInspectError::MalformedArchive("ZIP64 EOCD offset overflow".to_owned())
            })?;
            if z64_pos.saturating_add(56) > loc_pos
                || bytes.get(z64_pos..z64_pos.saturating_add(4)) != Some(b"PK\x06\x06")
            {
                return Err(ArchiveInspectError::MalformedArchive(
                    "invalid ZIP64 End-of-Central-Directory record".to_owned(),
                ));
            }
            if total_entries == u64::from(u16::MAX) {
                total_entries =
                    read_le_u64(bytes, z64_pos.saturating_add(32)).unwrap_or(total_entries);
            }
            if cd_size == u64::from(u32::MAX) {
                cd_size = read_le_u64(bytes, z64_pos.saturating_add(40)).unwrap_or(cd_size);
            }
            if cd_offset == u64::from(u32::MAX) {
                cd_offset = read_le_u64(bytes, z64_pos.saturating_add(48)).unwrap_or(cd_offset);
            }
        }
    }

    let cd_start = usize::try_from(cd_offset).map_err(|_| {
        ArchiveInspectError::MalformedArchive("ZIP central directory offset overflow".to_owned())
    })?;
    let cd_len = usize::try_from(cd_size).map_err(|_| {
        ArchiveInspectError::MalformedArchive("ZIP central directory size overflow".to_owned())
    })?;
    let cd_end = cd_start
        .checked_add(cd_len)
        .filter(|&end| end <= eocd_pos)
        .ok_or_else(|| {
            ArchiveInspectError::MalformedArchive(
                "ZIP central directory bounds exceed archive".to_owned(),
            )
        })?;

    let mut acc = ListingAcc::new(ArchiveFormat::Zip, limits, started);
    let mut cursor = cd_start;
    let mut parsed_count = 0_u64;

    while cursor < cd_end && parsed_count < total_entries {
        if cursor.saturating_add(46) > cd_end
            || bytes.get(cursor..cursor.saturating_add(4)) != Some(b"PK\x01\x02")
        {
            return Err(ArchiveInspectError::MalformedArchive(
                "invalid ZIP central directory file header".to_owned(),
            ));
        }

        let gp_flags = read_le_u16(bytes, cursor.saturating_add(8)).unwrap_or(0);
        let mut comp_size = u64::from(read_le_u32(bytes, cursor.saturating_add(20)).unwrap_or(0));
        let mut uncomp_size = u64::from(read_le_u32(bytes, cursor.saturating_add(24)).unwrap_or(0));
        let name_len = usize::from(read_le_u16(bytes, cursor.saturating_add(28)).unwrap_or(0));
        let extra_len = usize::from(read_le_u16(bytes, cursor.saturating_add(30)).unwrap_or(0));
        let comment_len = usize::from(read_le_u16(bytes, cursor.saturating_add(32)).unwrap_or(0));
        let ext_attr = read_le_u32(bytes, cursor.saturating_add(38)).unwrap_or(0);

        let name_start = cursor.saturating_add(46);
        let name_end = name_start.saturating_add(name_len);
        let extra_end = name_end.saturating_add(extra_len);
        let record_end = extra_end.saturating_add(comment_len);
        if record_end > cd_end {
            return Err(ArchiveInspectError::MalformedArchive(
                "truncated ZIP central directory variable fields".to_owned(),
            ));
        }

        let name_slice = bytes.get(name_start..name_end).unwrap_or(&[]);
        let path = String::from_utf8_lossy(name_slice).into_owned();
        if comp_size == u64::from(u32::MAX) || uncomp_size == u64::from(u32::MAX) {
            let extra_slice = bytes.get(name_end..extra_end).unwrap_or(&[]);
            parse_zip64_extra(extra_slice, &mut uncomp_size, &mut comp_size);
        }

        let unix_mode = (ext_attr >> 16) & 0o17_0000;
        let dos_dir = (ext_attr & 0x10) != 0;
        let is_symlink = unix_mode == 0o12_0000;
        let is_dir = !is_symlink && (path.ends_with('/') || unix_mode == 0o04_0000 || dos_dir);
        let is_encrypted = (gp_flags & 0x0001) != 0;

        let keep_going = acc.push_entry(
            path,
            comp_size,
            uncomp_size,
            is_dir,
            is_symlink,
            is_encrypted,
        )?;
        parsed_count = parsed_count.saturating_add(1);
        cursor = record_end;
        if !keep_going {
            break;
        }
    }

    acc.finalize()
}

fn parse_zip64_extra(extra: &[u8], uncomp_size: &mut u64, comp_size: &mut u64) {
    let mut pos = 0_usize;
    while pos.saturating_add(4) <= extra.len() {
        let Some(tag) = read_le_u16(extra, pos) else {
            break;
        };
        let Some(sz) = read_le_u16(extra, pos.saturating_add(2)).map(usize::from) else {
            break;
        };
        let body_start = pos.saturating_add(4);
        let body_end = body_start.saturating_add(sz);
        if body_end > extra.len() {
            break;
        }
        if tag == 0x0001 {
            let mut off = body_start;
            if *uncomp_size == u64::from(u32::MAX)
                && off.saturating_add(8) <= body_end
                && let Some(val) = read_le_u64(extra, off)
            {
                *uncomp_size = val;
                off = off.saturating_add(8);
            }
            if *comp_size == u64::from(u32::MAX)
                && off.saturating_add(8) <= body_end
                && let Some(val) = read_le_u64(extra, off)
            {
                *comp_size = val;
            }
            return;
        }
        pos = body_end;
    }
}

// ============================================================================
// USTAR / PAX TAR
// ============================================================================

fn verify_tar_header_checksum(block: &[u8]) -> bool {
    if block.len() < 512 {
        return false;
    }
    if block.iter().all(|&b| b == 0) {
        return false;
    }
    let Some(expected) = parse_tar_octal_or_base256(block.get(148..156).unwrap_or(&[])) else {
        return false;
    };
    let mut unsigned_sum = 0_u64;
    for (idx, &b) in block.iter().enumerate() {
        let eff = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum = unsigned_sum.saturating_add(u64::from(eff));
    }
    unsigned_sum == expected
}

fn parse_tar_octal_or_base256(field: &[u8]) -> Option<u64> {
    let first = *field.first()?;
    if (first & 0x80) != 0 {
        // GNU base-256 integer encoding: bit 6 (`0x40`) is the sign bit; reject negative sizes.
        if (first & 0x40) != 0 {
            return None;
        }
        let mut acc = u64::from(first & 0x3F);
        for &b in field.get(1..).unwrap_or(&[]) {
            acc = acc.checked_mul(256)?.checked_add(u64::from(b))?;
        }
        return Some(acc);
    }
    let trimmed_end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = core::str::from_utf8(field.get(..trimmed_end).unwrap_or(&[]))
        .ok()?
        .trim();
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn read_c_string_lossy(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(field.get(..end).unwrap_or(&[])).into_owned()
}

fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<u64>) {
    let mut path_override = None;
    let mut size_override = None;
    let mut pos = 0_usize;
    while pos < data.len() {
        let rest = data.get(pos..).unwrap_or(&[]);
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            break;
        };
        let len_str = core::str::from_utf8(rest.get(..sp).unwrap_or(&[])).ok();
        let Some(rec_len) = len_str.and_then(|s| s.parse::<usize>().ok()) else {
            break;
        };
        if rec_len == 0 || pos.saturating_add(rec_len) > data.len() {
            break;
        }
        let rec = data
            .get(pos.saturating_add(sp).saturating_add(1)..pos.saturating_add(rec_len))
            .unwrap_or(&[]);
        let rec_trimmed = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(kv) = core::str::from_utf8(rec_trimmed).ok()
            && let Some((k, v)) = kv.split_once('=')
        {
            if k == "path" {
                path_override = Some(v.to_owned());
            } else if k == "size"
                && let Ok(sz) = v.parse::<u64>()
            {
                size_override = Some(sz);
            }
        }
        pos = pos.saturating_add(rec_len);
    }
    (path_override, size_override)
}

fn parse_tar_headers(
    bytes: &[u8],
    limits: &ArchiveInspectLimits,
    started: Instant,
) -> Result<ArchiveListing, ArchiveInspectError> {
    let mut acc = ListingAcc::new(ArchiveFormat::Tar, limits, started);
    let mut offset = 0_usize;
    let mut next_pax_path: Option<String> = None;
    let mut next_pax_size: Option<u64> = None;
    let mut next_gnu_longname: Option<String> = None;

    while offset.saturating_add(512) <= bytes.len() {
        let block = bytes.get(offset..offset.saturating_add(512)).unwrap_or(&[]);
        if block.iter().all(|&b| b == 0) {
            break;
        }
        if !verify_tar_header_checksum(block) {
            return Err(ArchiveInspectError::MalformedArchive(
                "invalid TAR header checksum".to_owned(),
            ));
        }

        let header_size = parse_tar_octal_or_base256(block.get(124..136).unwrap_or(&[]))
            .ok_or_else(|| {
                ArchiveInspectError::MalformedArchive("invalid TAR entry size".to_owned())
            })?;
        let typeflag = block.get(156).copied().unwrap_or(b'0');
        let raw_name = read_c_string_lossy(block.get(0..100).unwrap_or(&[]));
        let raw_prefix = read_c_string_lossy(block.get(345..500).unwrap_or(&[]));

        let data_start = offset.saturating_add(512);
        let data_end_exact =
            data_start.saturating_add(usize::try_from(header_size).unwrap_or(usize::MAX));
        let is_meta_entry = matches!(typeflag, b'x' | b'g' | b'L');
        let pax_size_opt = if is_meta_entry {
            None
        } else {
            next_pax_size.take()
        };
        let remaining_u64 = u64::try_from(bytes.len().saturating_sub(data_start)).unwrap_or(0);
        let skip_size = if header_size == 0
            && let Some(pax_sz) = pax_size_opt
            && pax_sz <= remaining_u64
        {
            pax_sz
        } else {
            header_size
        };
        let padded_len_u64 = skip_size
            .div_ceil(512)
            .checked_mul(512)
            .ok_or(ArchiveInspectError::CompressionBomb)?;
        let padded_len = usize::try_from(padded_len_u64).map_err(|_| {
            ArchiveInspectError::MalformedArchive("TAR entry offset overflow".to_owned())
        })?;
        let next_offset = data_start
            .checked_add(padded_len)
            .filter(|&n| n <= bytes.len())
            .ok_or_else(|| {
                ArchiveInspectError::MalformedArchive("TAR entry data truncated".to_owned())
            })?;

        match typeflag {
            b'x' => {
                if header_size <= 64 * 1024
                    && let Some(pax_bytes) = bytes.get(data_start..data_end_exact)
                {
                    let (p, s) = parse_pax_records(pax_bytes);
                    next_pax_path = p;
                    next_pax_size = s;
                }
            }
            b'g' => {
                // Global PAX header ignored cleanly.
            }
            b'L' => {
                if header_size <= 64 * 1024
                    && let Some(name_bytes) = bytes.get(data_start..data_end_exact)
                {
                    next_gnu_longname = Some(read_c_string_lossy(name_bytes));
                }
            }
            _ => {
                let effective_path = if let Some(pax_p) = next_pax_path.take() {
                    let _ = next_gnu_longname.take();
                    pax_p
                } else if let Some(gnu_p) = next_gnu_longname.take() {
                    gnu_p
                } else if raw_prefix.is_empty() {
                    raw_name
                } else {
                    format!("{raw_prefix}/{raw_name}")
                };
                let effective_size = pax_size_opt.unwrap_or(header_size);
                let is_dir = typeflag == b'5' || effective_path.ends_with('/');
                let is_symlink = matches!(typeflag, b'1' | b'2');
                let keep_going = acc.push_entry(
                    effective_path,
                    effective_size,
                    effective_size,
                    is_dir,
                    is_symlink,
                    false,
                )?;
                if !keep_going {
                    offset = next_offset;
                    break;
                }
            }
        }
        offset = next_offset;
    }
    let _ = offset;

    acc.finalize()
}

// ============================================================================
// 7z Signature Header + Uncompressed Header Metadata
// ============================================================================

fn read_7z_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *bytes.get(*pos)?;
    *pos = pos.saturating_add(1);
    let mut mask = 0x80_u8;
    let mut value = 0_u64;
    for i in 0..8_u32 {
        if (first & mask) == 0 {
            let high = u64::from(first & mask.saturating_sub(1));
            value |= high << i.saturating_mul(8);
            return Some(value);
        }
        let b = *bytes.get(*pos)?;
        *pos = pos.saturating_add(1);
        value |= u64::from(b) << i.saturating_mul(8);
        mask >>= 1;
    }
    Some(value)
}

fn parse_7z_headers(
    bytes: &[u8],
    limits: &ArchiveInspectLimits,
    started: Instant,
) -> Result<ArchiveListing, ArchiveInspectError> {
    if bytes.len() < 32 {
        return Err(ArchiveInspectError::MalformedArchive(
            "7z archive shorter than 32-byte signature header".to_owned(),
        ));
    }
    let next_hdr_off = read_le_u64(bytes, 12)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| {
            ArchiveInspectError::MalformedArchive("invalid 7z header offset".to_owned())
        })?;
    let next_hdr_sz = read_le_u64(bytes, 20)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| {
            ArchiveInspectError::MalformedArchive("invalid 7z header size".to_owned())
        })?;

    let hdr_start = 32_usize.checked_add(next_hdr_off).ok_or_else(|| {
        ArchiveInspectError::MalformedArchive("7z header start overflow".to_owned())
    })?;
    let hdr_end = hdr_start
        .checked_add(next_hdr_sz)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| {
            ArchiveInspectError::MalformedArchive("7z next header bounds exceed archive".to_owned())
        })?;

    let mut acc = ListingAcc::new(ArchiveFormat::SevenZip, limits, started);
    if next_hdr_sz == 0 {
        acc.listing
            .warnings
            .push("empty 7z metadata header".to_owned());
        return acc.finalize();
    }

    let next_hdr = bytes.get(hdr_start..hdr_end).unwrap_or(&[]);
    match next_hdr.first().copied() {
        Some(0x17) => {
            acc.listing.warnings.push(
                "7z metadata header is compressed/encoded; entry listing skipped without decompression"
                    .to_owned(),
            );
        }
        Some(0x01) => {
            parse_7z_uncompressed_names(next_hdr, &mut acc)?;
        }
        Some(other) => {
            acc.listing.warnings.push(format!(
                "unsupported 7z header tag 0x{other:02x}; entry listing skipped"
            ));
        }
        None => {}
    }

    acc.finalize()
}

fn skip_7z_archive_properties(hdr: &[u8], pos: &mut usize) -> bool {
    while *pos < hdr.len() {
        let prop_id = *hdr.get(*pos).unwrap_or(&0);
        *pos = pos.saturating_add(1);
        if prop_id == 0x00 {
            return true;
        }
        let Some(sz_u64) = read_7z_u64(hdr, pos) else {
            return false;
        };
        let Ok(sz) = usize::try_from(sz_u64) else {
            return false;
        };
        let Some(next) = pos.checked_add(sz).filter(|&end| end <= hdr.len()) else {
            return false;
        };
        *pos = next;
    }
    false
}

fn parse_7z_uncompressed_names(
    hdr: &[u8],
    acc: &mut ListingAcc<'_>,
) -> Result<(), ArchiveInspectError> {
    // Walk top-level kHeader sections in order without byte-scanning raw stream payloads.
    let mut pos = 1_usize;
    let mut found_files_info = false;
    while pos < hdr.len() {
        let tag = *hdr.get(pos).unwrap_or(&0);
        pos = pos.saturating_add(1);
        match tag {
            0x00 => break,
            // kArchiveProperties: sequence of (prop_id, prop_size, bytes) terminated by kEnd (0x00).
            0x02 => {
                if !skip_7z_archive_properties(hdr, &mut pos) {
                    acc.listing.warnings.push(
                        "7z kArchiveProperties malformed; stopped before kFilesInfo".to_owned(),
                    );
                    return Ok(());
                }
            }
            // kFilesInfo: extract inline UTF-16LE kName (0x11) entries.
            0x05 => {
                found_files_info = true;
                let Some(num_files_u64) = read_7z_u64(hdr, &mut pos) else {
                    break;
                };
                let num_files = usize::try_from(num_files_u64).unwrap_or(usize::MAX);
                while pos < hdr.len() {
                    let prop = *hdr.get(pos).unwrap_or(&0);
                    pos = pos.saturating_add(1);
                    if prop == 0x00 {
                        break;
                    }
                    let Some(prop_sz_u64) = read_7z_u64(hdr, &mut pos) else {
                        break;
                    };
                    let Ok(prop_sz) = usize::try_from(prop_sz_u64) else {
                        break;
                    };
                    if pos.saturating_add(prop_sz) > hdr.len() {
                        break;
                    }
                    let body = hdr.get(pos..pos.saturating_add(prop_sz)).unwrap_or(&[]);
                    pos = pos.saturating_add(prop_sz);
                    if prop == 0x11 && body.first() == Some(&0) {
                        // External byte == 0: UTF-16LE NUL-terminated names follow inline.
                        let mut raw_names = body.get(1..).unwrap_or(&[]);
                        let mut parsed = 0_usize;
                        while !raw_names.is_empty() && parsed < num_files {
                            let mut utf16 = Vec::new();
                            let mut end_bytes = raw_names.len();
                            for (pair_idx, chunk) in raw_names.as_chunks::<2>().0.iter().enumerate()
                            {
                                let code = u16::from_le_bytes(*chunk);
                                if code == 0 {
                                    end_bytes = pair_idx.saturating_add(1).saturating_mul(2);
                                    break;
                                }
                                utf16.push(code);
                            }
                            let name = String::from_utf16_lossy(&utf16);
                            if !name.is_empty() {
                                let is_dir = name.ends_with('/') || name.ends_with('\\');
                                if !acc.push_entry(name, 0, 0, is_dir, false, false)? {
                                    return Ok(());
                                }
                            }
                            raw_names = raw_names.get(end_bytes..).unwrap_or(&[]);
                            parsed = parsed.saturating_add(1);
                        }
                    }
                }
                break;
            }
            // kAdditionalStreamsInfo (0x03) / kMainStreamsInfo (0x04) / unknown sections contain
            // variable-length binary sub-structures where 0x05 bytes can occur inside lengths/CRCs.
            // Refuse naive byte-scanning so spoofed or unparsed sections never hide real entries.
            other => {
                acc.listing.warnings.push(format!(
                    "7z header section 0x{other:02x} precedes kFilesInfo; entry listing incomplete without full 7z stream parser"
                ));
                return Ok(());
            }
        }
    }
    if !found_files_info {
        acc.listing
            .warnings
            .push("7z metadata header contained no kFilesInfo section".to_owned());
    }
    Ok(())
}

// ============================================================================
// RAR v4 & RAR v5 Header Parsing
// ============================================================================

fn parse_rar4_headers(
    bytes: &[u8],
    limits: &ArchiveInspectLimits,
    started: Instant,
) -> Result<ArchiveListing, ArchiveInspectError> {
    let mut acc = ListingAcc::new(ArchiveFormat::Rar4, limits, started);
    let mut pos = 7_usize;
    while pos.saturating_add(7) <= bytes.len() {
        let head_type = *bytes.get(pos.saturating_add(2)).unwrap_or(&0);
        let head_flags = read_le_u16(bytes, pos.saturating_add(3)).unwrap_or(0);
        let head_size = usize::from(read_le_u16(bytes, pos.saturating_add(5)).unwrap_or(0));
        if head_size < 7 || pos.saturating_add(head_size) > bytes.len() {
            return Err(ArchiveInspectError::MalformedArchive(
                "invalid RAR4 block header size".to_owned(),
            ));
        }

        if head_type == 0x73 && (head_flags & 0x0080) != 0 {
            acc.listing
                .warnings
                .push("RAR4 archive uses encrypted headers; entry listing unavailable".to_owned());
            break;
        }

        let add_size = if head_type == 0x74 || (head_flags & 0x8000) != 0 {
            u64::from(read_le_u32(bytes, pos.saturating_add(7)).unwrap_or(0))
        } else {
            0
        };
        let mut skip_data_size = add_size;

        if head_type == 0x74 {
            let mut pack_size = add_size;
            let mut unp_size = u64::from(read_le_u32(bytes, pos.saturating_add(11)).unwrap_or(0));
            let name_size = usize::from(read_le_u16(bytes, pos.saturating_add(26)).unwrap_or(0));
            let attrs = read_le_u32(bytes, pos.saturating_add(28)).unwrap_or(0);
            let mut name_off = pos.saturating_add(32);
            if (head_flags & 0x0100) != 0 {
                if head_size < 40 {
                    return Err(ArchiveInspectError::MalformedArchive(
                        "truncated RAR4 LHD_LARGE header".to_owned(),
                    ));
                }
                let high_pack = u64::from(read_le_u32(bytes, name_off).unwrap_or(0));
                let high_unp =
                    u64::from(read_le_u32(bytes, name_off.saturating_add(4)).unwrap_or(0));
                pack_size |= high_pack << 32;
                unp_size |= high_unp << 32;
                name_off = name_off.saturating_add(8);
            }
            skip_data_size = pack_size;
            let name_end = name_off
                .saturating_add(name_size)
                .min(pos.saturating_add(head_size));
            let raw_name = bytes.get(name_off..name_end).unwrap_or(&[]);
            let name_only = raw_name.split(|&b| b == 0).next().unwrap_or(raw_name);
            let path = String::from_utf8_lossy(name_only).into_owned();
            let is_dir = (head_flags & 0x00E0) == 0x00E0 || (attrs & 0x10) != 0;
            let is_encrypted = (head_flags & 0x0004) != 0;
            if !acc.push_entry(path, pack_size, unp_size, is_dir, false, is_encrypted)? {
                break;
            }
        }

        if head_type == 0x7B {
            break;
        }
        let step_u64 = u64::try_from(head_size)
            .ok()
            .and_then(|h| h.checked_add(skip_data_size))
            .ok_or(ArchiveInspectError::CompressionBomb)?;
        let step = usize::try_from(step_u64).map_err(|_| {
            ArchiveInspectError::MalformedArchive("RAR4 block step overflow".to_owned())
        })?;
        pos = pos.checked_add(step).ok_or_else(|| {
            ArchiveInspectError::MalformedArchive("RAR4 offset overflow".to_owned())
        })?;
    }
    acc.finalize()
}

fn read_rar5_vint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0_u64;
    for shift_idx in 0..10_u32 {
        let b = *bytes.get(*pos)?;
        *pos = pos.saturating_add(1);
        let low = u64::from(b & 0x7F);
        val |= low << shift_idx.saturating_mul(7);
        if (b & 0x80) == 0 {
            return Some(val);
        }
    }
    None
}

fn parse_rar5_headers(
    bytes: &[u8],
    limits: &ArchiveInspectLimits,
    started: Instant,
) -> Result<ArchiveListing, ArchiveInspectError> {
    let mut acc = ListingAcc::new(ArchiveFormat::Rar5, limits, started);
    let mut pos = 8_usize;

    while pos.saturating_add(4) < bytes.len() {
        let mut cur = pos.saturating_add(4); // skip 32-bit header CRC
        let Some(header_size_u64) = read_rar5_vint(bytes, &mut cur) else {
            break;
        };
        let Ok(header_size) = usize::try_from(header_size_u64) else {
            return Err(ArchiveInspectError::MalformedArchive(
                "RAR5 header size overflow".to_owned(),
            ));
        };
        let header_end = cur
            .checked_add(header_size)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| {
                ArchiveInspectError::MalformedArchive("RAR5 block header truncated".to_owned())
            })?;

        let header_type = read_rar5_vint(bytes, &mut cur).unwrap_or(0);
        let header_flags = read_rar5_vint(bytes, &mut cur).unwrap_or(0);
        let extra_size = if (header_flags & 0x0001) != 0 {
            read_rar5_vint(bytes, &mut cur)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0)
        } else {
            0
        };
        let data_size = if (header_flags & 0x0002) != 0 {
            read_rar5_vint(bytes, &mut cur).unwrap_or(0)
        } else {
            0
        };

        if header_type == 4 {
            acc.listing
                .warnings
                .push("RAR5 headers are encrypted; entry listing unavailable".to_owned());
            break;
        }
        if header_type == 5 {
            break;
        }
        if header_type == 2 {
            let mut is_encrypted = false;
            let mut body_limit = header_end;
            if extra_size > 0 && extra_size <= header_end.saturating_sub(cur) {
                let extra_start = header_end.saturating_sub(extra_size);
                body_limit = extra_start;
                let mut ex_cur = extra_start;
                while ex_cur < header_end {
                    let Some(rec_sz_u64) = read_rar5_vint(bytes, &mut ex_cur) else {
                        break;
                    };
                    let Ok(rec_sz) = usize::try_from(rec_sz_u64) else {
                        break;
                    };
                    let Some(rec_end) = ex_cur.checked_add(rec_sz).filter(|&e| e <= header_end)
                    else {
                        break;
                    };
                    let Some(rec_type) = read_rar5_vint(bytes, &mut ex_cur) else {
                        break;
                    };
                    // `FHEXTRA_CRYPT` (0x01) marks per-file encryption in RAR5 extra records.
                    if rec_type == 0x01
                        || (rec_type == 0x03 && rec_end.saturating_sub(ex_cur) >= 34)
                    {
                        is_encrypted = true;
                    }
                    ex_cur = rec_end;
                }
            }
            let file_flags = read_rar5_vint(bytes, &mut cur).unwrap_or(0);
            let unpacked_size = read_rar5_vint(bytes, &mut cur).unwrap_or(0);
            let _attributes = read_rar5_vint(bytes, &mut cur);
            if (file_flags & 0x0002) != 0 {
                cur = cur.saturating_add(4); // mtime
            }
            if (file_flags & 0x0004) != 0 {
                cur = cur.saturating_add(4); // data CRC32
            }
            let _comp_info = read_rar5_vint(bytes, &mut cur);
            let _host_os = read_rar5_vint(bytes, &mut cur);
            let name_len = read_rar5_vint(bytes, &mut cur)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0);
            let name_end = cur.saturating_add(name_len).min(body_limit);
            let path =
                String::from_utf8_lossy(bytes.get(cur..name_end).unwrap_or(&[])).into_owned();
            let is_dir = (file_flags & 0x0001) != 0;
            if !acc.push_entry(path, data_size, unpacked_size, is_dir, false, is_encrypted)? {
                break;
            }
        }

        let data_usize = usize::try_from(data_size).map_err(|_| {
            ArchiveInspectError::MalformedArchive("RAR5 data size overflow".to_owned())
        })?;
        pos = header_end.checked_add(data_usize).ok_or_else(|| {
            ArchiveInspectError::MalformedArchive("RAR5 next offset overflow".to_owned())
        })?;
    }

    acc.finalize()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TestHeader {
        tag: String,
    }

    fn build_synthetic_zip(entries: &[(&str, u32, u32, u16, u32)]) -> Vec<u8> {
        let mut cd = Vec::new();
        for &(name, comp, uncomp, flags, ext_attr) in entries {
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&0x031E_u16.to_le_bytes()); // version made by (Unix)
            cd.extend_from_slice(&20_u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&flags.to_le_bytes());
            cd.extend_from_slice(&8_u16.to_le_bytes()); // deflate
            cd.extend_from_slice(&0_u16.to_le_bytes()); // mtime
            cd.extend_from_slice(&0_u16.to_le_bytes()); // mdate
            cd.extend_from_slice(&0_u32.to_le_bytes()); // crc32
            cd.extend_from_slice(&comp.to_le_bytes());
            cd.extend_from_slice(&uncomp.to_le_bytes());
            cd.extend_from_slice(&u16::try_from(name.len()).unwrap_or(0).to_le_bytes());
            cd.extend_from_slice(&0_u16.to_le_bytes()); // extra
            cd.extend_from_slice(&0_u16.to_le_bytes()); // comment
            cd.extend_from_slice(&0_u16.to_le_bytes()); // disk
            cd.extend_from_slice(&0_u16.to_le_bytes()); // int attr
            cd.extend_from_slice(&ext_attr.to_le_bytes());
            cd.extend_from_slice(&0_u32.to_le_bytes()); // local hdr offset
            cd.extend_from_slice(name.as_bytes());
        }
        let mut out = vec![0_u8; 30];
        if let Some(p) = out.get_mut(..4) {
            p.copy_from_slice(b"PK\x03\x04");
        }
        let cd_off = u32::try_from(out.len()).unwrap_or(0);
        let cd_sz = u32::try_from(cd.len()).unwrap_or(0);
        let count = u16::try_from(entries.len()).unwrap_or(0);
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_sz.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }

    fn build_ustar_header(name: &str, size: u64, typeflag: u8) -> [u8; 512] {
        let mut hdr = [0_u8; 512];
        let name_b = name.as_bytes();
        let copy_n = name_b.len().min(100);
        if let (Some(dst), Some(src)) = (hdr.get_mut(..copy_n), name_b.get(..copy_n)) {
            dst.copy_from_slice(src);
        }
        if let Some(m) = hdr.get_mut(100..108) {
            m.copy_from_slice(b"0000644\0");
        }
        let sz_str = format!("{size:011o}\0");
        if let Some(s) = hdr.get_mut(124..136) {
            s.copy_from_slice(sz_str.as_bytes());
        }
        if let Some(tf) = hdr.get_mut(156) {
            *tf = typeflag;
        }
        if let Some(u) = hdr.get_mut(257..263) {
            u.copy_from_slice(b"ustar\0");
        }
        if let Some(v) = hdr.get_mut(263..265) {
            v.copy_from_slice(b"00");
        }
        if let Some(c) = hdr.get_mut(148..156) {
            c.copy_from_slice(b"        ");
        }
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let sum_str = format!("{sum:06o}\0 ");
        if let Some(c) = hdr.get_mut(148..156) {
            c.copy_from_slice(sum_str.as_bytes());
        }
        hdr
    }

    #[test]
    fn framing_roundtrip_clean_eof_and_oversized_rejection() {
        let mut buf = Vec::new();
        let hdr = TestHeader {
            tag: "ok".to_owned(),
        };
        assert!(write_envelope(&mut buf, &hdr, b"hello-blob").is_ok());

        let mut reader = Cursor::new(&buf);
        let decoded: (TestHeader, Vec<u8>) = match read_envelope(&mut reader) {
            Ok(Some(v)) => v,
            other => panic!("unexpected read_envelope result: {other:?}"),
        };
        assert_eq!(decoded.0, hdr);
        assert_eq!(decoded.1, b"hello-blob");
        assert!(matches!(
            read_envelope::<_, TestHeader>(&mut reader),
            Ok(None)
        ));

        // Truncated header returns UnexpectedEof.
        let mut trunc = Cursor::new(&[0_u8, 1_u8]);
        let trunc_res = read_frame(&mut trunc);
        assert!(matches!(
            trunc_res,
            Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof
        ));

        // Oversized length prefix fails without panic or multi-GiB alloc.
        let mut huge = [0_u8; 8];
        let bad_len = u32::try_from(MAX_WORKER_FRAME_BYTES.saturating_add(1)).unwrap_or(u32::MAX);
        if let Some(prefix) = huge.get_mut(..4) {
            prefix.copy_from_slice(&bad_len.to_be_bytes());
        }
        let huge_res = read_frame(&mut Cursor::new(&huge));
        assert!(matches!(
            huge_res,
            Err(ref e) if e.kind() == io::ErrorKind::InvalidData
        ));
    }

    #[test]
    fn zip_header_inspector_flags_risks_and_rejects_bomb_and_deep_nesting() {
        let zip = build_synthetic_zip(&[
            ("docs/readme.txt", 100, 200, 0, 0),
            ("../escape.sh", 50, 100, 0, 0),
            ("nested.zip", 120, 200, 1, 0),
        ]);
        let listing = inspect_archive_headers(&zip, "bundle.zip", &ArchiveInspectLimits::default())
            .unwrap_or_else(|e| panic!("zip inspect failed: {e}"));
        assert_eq!(listing.format, ArchiveFormat::Zip);
        assert_eq!(listing.entries.len(), 3);
        let entry1 = listing
            .entries
            .get(1)
            .unwrap_or_else(|| panic!("missing entry 1"));
        assert!(entry1.has_path_traversal);
        assert!(entry1.is_executable_or_script);
        let entry2 = listing
            .entries
            .get(2)
            .unwrap_or_else(|| panic!("missing entry 2"));
        assert!(entry2.is_encrypted);
        assert!(entry2.is_nested_archive);

        // 1000:1 compression ratio rejected.
        let bomb = build_synthetic_zip(&[("42.bin", 1_024, 1_024 * 1_000, 0, 0)]);
        let bomb_err = inspect_archive_headers(&bomb, "42.zip", &ArchiveInspectLimits::default());
        assert_eq!(bomb_err, Err(ArchiveInspectError::CompressionBomb));

        // Deep nested archive chain > max_nesting_depth (4) rejected.
        let deep = build_synthetic_zip(&[("a.zip/b.zip/c.zip/d.zip/e.zip", 10, 10, 0, 0)]);
        let deep_err = inspect_archive_headers(&deep, "deep.zip", &ArchiveInspectLimits::default());
        assert_eq!(deep_err, Err(ArchiveInspectError::NestingLimitExceeded));
    }

    #[test]
    fn tar_7z_and_rar_magic_header_inspection_works() {
        let mut tar = Vec::new();
        tar.extend_from_slice(&build_ustar_header("bin/run.bat", 4, b'0'));
        tar.extend_from_slice(&[0_u8; 512]);
        tar.extend_from_slice(&[0_u8; 1024]);
        let tar_res = inspect_archive_headers(&tar, "test.tar", &ArchiveInspectLimits::default())
            .unwrap_or_else(|e| panic!("tar inspect failed: {e}"));
        assert_eq!(tar_res.format, ArchiveFormat::Tar);
        assert_eq!(tar_res.entries.len(), 1);
        assert!(
            tar_res
                .entries
                .first()
                .is_some_and(|e| e.is_executable_or_script)
        );

        // 7z with kEncodedHeader triggers warning without decompressing.
        let mut sz = vec![0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04];
        sz.extend_from_slice(&[0_u8; 4]);
        sz.extend_from_slice(&0_u64.to_le_bytes()); // offset 0
        sz.extend_from_slice(&1_u64.to_le_bytes()); // size 1
        sz.extend_from_slice(&[0_u8; 4]);
        sz.push(0x17); // kEncodedHeader
        let sz_res = inspect_archive_headers(&sz, "enc.7z", &ArchiveInspectLimits::default())
            .unwrap_or_else(|e| panic!("7z inspect failed: {e}"));
        assert_eq!(sz_res.format, ArchiveFormat::SevenZip);
        assert!(!sz_res.warnings.is_empty());

        let mut rar5 = b"Rar!\x1A\x07\x01\x00".to_vec();
        rar5.extend_from_slice(&[0_u8; 4]); // crc
        rar5.push(2); // header size = 2
        rar5.push(4); // type = ArchiveEncryptionHeader
        rar5.push(0); // flags
        let rar_res = inspect_archive_headers(&rar5, "enc.rar", &ArchiveInspectLimits::default())
            .unwrap_or_else(|e| panic!("rar5 inspect failed: {e}"));
        assert_eq!(rar_res.format, ArchiveFormat::Rar5);
        assert!(!rar_res.warnings.is_empty());
    }

    #[test]
    fn tar_base256_rejects_negative_or_overflow_and_7z_warns_on_main_streams_info() {
        // GNU base-256 positive value fits u64 cleanly.
        let mut valid_b256 = [0_u8; 12];
        valid_b256[0] = 0x80;
        valid_b256[11] = 42;
        assert_eq!(parse_tar_octal_or_base256(&valid_b256), Some(42));

        // Negative GNU base-256 (bit 0x40 set) must be rejected.
        let mut neg_b256 = [0_u8; 12];
        neg_b256[0] = 0xC0;
        assert_eq!(parse_tar_octal_or_base256(&neg_b256), None);

        // > 64-bit GNU base-256 value must return None instead of silently overflowing/truncating.
        let mut huge_b256 = [0_u8; 12];
        huge_b256[0] = 0x80;
        huge_b256[1] = 0x01;
        huge_b256[11] = 0x01;
        assert_eq!(parse_tar_octal_or_base256(&huge_b256), None);

        // 7z uncompressed header with kMainStreamsInfo (0x04) preceding kFilesInfo must emit a
        // warning instead of blindly scanning raw stream bytes for 0x05.
        let mut sz = vec![0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04];
        sz.extend_from_slice(&[0_u8; 4]);
        let body = [0x01_u8, 0x04, 0x05, 0x00]; // kHeader -> kMainStreamsInfo (contains 0x05 byte)
        sz.extend_from_slice(&0_u64.to_le_bytes());
        sz.extend_from_slice(&(body.len() as u64).to_le_bytes());
        sz.extend_from_slice(&[0_u8; 4]);
        sz.extend_from_slice(&body);
        let sz_res = inspect_archive_headers(&sz, "streams.7z", &ArchiveInspectLimits::default())
            .unwrap_or_else(|e| panic!("7z streams inspect failed: {e}"));
        assert!(sz_res.entries.is_empty());
        assert!(
            sz_res
                .warnings
                .iter()
                .any(|w| w.contains("0x04") && w.contains("kFilesInfo")),
            "expected warning for unparsed 7z section before kFilesInfo, got {:?}",
            sz_res.warnings
        );
    }

    #[test]
    fn m19_tar_pax_size_rar4_lhd_large_and_rar5_encrypted_file() {
        // 1a) TAR PAX size=1024 with ustar header_size=0 skips 1024 payload bytes without desync.
        let pax_rec = b"13 size=1024\n";
        let pax_hdr = build_ustar_header("PaxHeader/big.bin", pax_rec.len() as u64, b'x');
        let mut tar_pax = Vec::new();
        tar_pax.extend_from_slice(&pax_hdr);
        let mut pax_blk = [0_u8; 512];
        if let Some(dst) = pax_blk.get_mut(..pax_rec.len()) {
            dst.copy_from_slice(pax_rec);
        }
        tar_pax.extend_from_slice(&pax_blk);
        tar_pax.extend_from_slice(&build_ustar_header("big.bin", 0, b'0'));
        tar_pax.extend_from_slice(&[0x41_u8; 1024]);
        tar_pax.extend_from_slice(&build_ustar_header("second.exe", 0, b'0'));
        tar_pax.extend_from_slice(&[0_u8; 1024]);
        let tar_listing =
            inspect_archive_headers(&tar_pax, "pax.tar", &ArchiveInspectLimits::default())
                .unwrap_or_else(|e| panic!("tar pax inspect failed: {e}"));
        assert_eq!(tar_listing.entries.len(), 2);
        assert_eq!(
            tar_listing.entries.first().map(|e| e.uncompressed_size),
            Some(1024)
        );
        assert_eq!(
            tar_listing.entries.get(1).map(|e| e.path.as_str()),
            Some("second.exe")
        );
        assert!(
            tar_listing
                .entries
                .get(1)
                .is_some_and(|e| e.is_executable_or_script)
        );

        // 1b) TAR PAX >8 GiB size header with ustar header_size=0 reports >8 GiB safely.
        let huge_rec = b"19 size=9000000000\n";
        let mut tar_huge = Vec::new();
        tar_huge.extend_from_slice(&build_ustar_header(
            "PaxHeader/huge.iso",
            huge_rec.len() as u64,
            b'x',
        ));
        let mut huge_blk = [0_u8; 512];
        if let Some(dst) = huge_blk.get_mut(..huge_rec.len()) {
            dst.copy_from_slice(huge_rec);
        }
        tar_huge.extend_from_slice(&huge_blk);
        tar_huge.extend_from_slice(&build_ustar_header("huge.iso", 0, b'0'));
        tar_huge.extend_from_slice(&[0_u8; 1024]);
        let huge_listing =
            inspect_archive_headers(&tar_huge, "huge.tar", &ArchiveInspectLimits::default())
                .unwrap_or_else(|e| panic!("tar >8GiB pax inspect failed: {e}"));
        assert_eq!(huge_listing.entries.len(), 1);
        assert_eq!(
            huge_listing.entries.first().map(|e| e.uncompressed_size),
            Some(9_000_000_000)
        );

        // 2) RAR4 LHD_LARGE (0x0100) with high_pack > 0 skips full 64-bit pack_size instead of overflowing/desyncing.
        let mut rar4 = b"Rar!\x1A\x07\x00".to_vec();
        let name = b"big4.bin";
        let head_size = 40_u16.saturating_add(u16::try_from(name.len()).unwrap_or(0));
        let mut hdr = vec![0_u8; usize::from(head_size)];
        if let Some(b) = hdr.get_mut(2) {
            *b = 0x74; // FILE_HEAD
        }
        if let Some(s) = hdr.get_mut(3..5) {
            s.copy_from_slice(&0x0100_u16.to_le_bytes()); // LHD_LARGE
        }
        if let Some(s) = hdr.get_mut(5..7) {
            s.copy_from_slice(&head_size.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(7..11) {
            s.copy_from_slice(&0_u32.to_le_bytes()); // low pack = 0
        }
        if let Some(s) = hdr.get_mut(11..15) {
            s.copy_from_slice(&0_u32.to_le_bytes()); // low unp = 0
        }
        if let Some(s) = hdr.get_mut(26..28) {
            s.copy_from_slice(&(u16::try_from(name.len()).unwrap_or(0)).to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(32..36) {
            s.copy_from_slice(&1_u32.to_le_bytes()); // high_pack = 1 => 4 GiB packed!
        }
        if let Some(s) = hdr.get_mut(36..40) {
            s.copy_from_slice(&1_u32.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(40..) {
            s.copy_from_slice(name);
        }
        rar4.extend_from_slice(&hdr);
        // Second entry starts immediately if high_pack wasn't skipped; with LHD_LARGE skip of 4 GiB,
        // the loop advances past `bytes.len()` rather than reading trailing garbage as a second header.
        rar4.extend_from_slice(&[0_u8; 32]);
        let rar4_res =
            inspect_archive_headers(&rar4, "large.rar", &ArchiveInspectLimits::default())
                .unwrap_or_else(|e| panic!("rar4 inspect failed: {e}"));
        assert_eq!(rar4_res.entries.len(), 1);
        assert_eq!(
            rar4_res.entries.first().map(|e| e.compressed_size),
            Some(1_u64 << 32)
        );

        // 3) RAR5 file header with FHEXTRA_CRYPT (0x01) marks `is_encrypted = true` (while HTIME 0x03 stays false).
        let build_rar5_file = |fname: &[u8], extra_rec_type: u8, extra_payload_len: usize| {
            let mut body = Vec::new();
            body.push(2); // header_type = File
            body.push(0x01); // header_flags = HFL_EXTRA
            let mut extra = Vec::new();
            extra.push(u8::try_from(extra_payload_len.saturating_add(1)).unwrap_or(1));
            extra.push(extra_rec_type);
            extra.extend(std::iter::repeat_n(0_u8, extra_payload_len));
            body.push(u8::try_from(extra.len()).unwrap_or(0)); // extra_size
            body.push(0); // file_flags
            body.push(10); // unpacked_size
            body.push(0); // attributes
            body.push(0); // comp_info
            body.push(0); // host_os
            body.push(u8::try_from(fname.len()).unwrap_or(0));
            body.extend_from_slice(fname);
            body.extend_from_slice(&extra);
            let mut blk = vec![0_u8; 4]; // crc32
            blk.push(u8::try_from(body.len()).unwrap_or(0));
            blk.extend_from_slice(&body);
            blk
        };
        let mut rar5 = b"Rar!\x1A\x07\x01\x00".to_vec();
        rar5.extend_from_slice(&build_rar5_file(b"secret.bin", 0x01, 4));
        rar5.extend_from_slice(&build_rar5_file(b"plain.bin", 0x03, 5));
        let rar5_res =
            inspect_archive_headers(&rar5, "mixed5.rar", &ArchiveInspectLimits::default())
                .unwrap_or_else(|e| panic!("rar5 mixed inspect failed: {e}"));
        assert_eq!(rar5_res.entries.len(), 2);
        assert_eq!(
            rar5_res.entries.first().map(|e| e.path.as_str()),
            Some("secret.bin")
        );
        assert!(rar5_res.entries.first().is_some_and(|e| e.is_encrypted));
        assert_eq!(
            rar5_res.entries.get(1).map(|e| e.path.as_str()),
            Some("plain.bin")
        );
        assert!(rar5_res.entries.get(1).is_some_and(|e| !e.is_encrypted));
    }
}
