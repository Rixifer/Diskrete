//! Local-only file inspection (magic-byte mismatch + streaming SHA-256) and
//! opt-in OS scanner integration requesting no remediation with 3-bucket verdict
//! classification (`Clean`, `PuaOrCrack`, `Malware`).
//!
//! No app-initiated network calls, telemetry, shell invocation, or auto-delete.

use std::fs::{File, OpenOptions, symlink_metadata};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::exec_launcher::{DirectExecRunner, ExecRequest, ExecRunner};

use bt_disk::DiskError;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const READ_CHUNK_BYTES: usize = 64 * 1024;
const MAGIC_HEADER_BYTES: usize = 64;
const STATIC_SAMPLE_BYTES: usize = 64 * 1024;
const ZIP_BOMB_MIN_ENTRY_BYTES: u64 = 100 * 1024 * 1024;
const ZIP_BOMB_MIN_TOTAL_BYTES: u64 = 50 * 1024 * 1024;
const ZIP_BOMB_RATIO: u64 = 100;
const SCAN_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_SCANNER_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum payload bytes copied into an owner-only snapshot before running an OS scanner (`512 MiB`).
pub const MAX_SCAN_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

static SNAPSHOT_NONCE: AtomicU64 = AtomicU64::new(1);

const WIN_LNK_HEADER: [u8; 8] = [0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00];

const BENIGN_MEDIA_OR_DOC_EXTS: &[&str] = &[
    "mp4", "mkv", "avi", "mov", "wmv", "webm", "m4v", "ts", "flv", "vob", "ogv", "mp3", "flac",
    "wav", "aac", "ogg", "m4a", "opus", "jpg", "jpeg", "png", "gif", "webp", "bmp", "avif", "heic",
    "pdf", "txt", "srt", "sub", "ass", "nfo", "epub", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "csv", "zip", "rar", "7z",
];

/// Curated executable, script, shortcut, disk-image, macro-enabled, and code-running extensions
/// flagged in pre-download filename safety checks and pre-deselected by default.
pub const DANGEROUS_FILENAME_EXTS: &[&str] = &[
    "exe",
    "bat",
    "cmd",
    "com",
    "scr",
    "msi",
    "msp",
    "ps1",
    "psm1",
    "psd1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "lnk",
    "hta",
    "sh",
    "app",
    "dmg",
    "pkg",
    "apk",
    "jar",
    "iso",
    "img",
    "vhd",
    "vhdx",
    "vmdk",
    "dll",
    "sys",
    "cab",
    "pif",
    "gadget",
    "msc",
    "cpl",
    "reg",
    "inf",
    "scf",
    "url",
    "deb",
    "rpm",
    "chm",
    "hlp",
    "msu",
    "msix",
    "msixbundle",
    "appx",
    "appxbundle",
    "appinstaller",
    "appref-ms",
    "diagcab",
    "wsc",
    "sct",
    "xll",
    "library-ms",
    "search-ms",
    "searchconnector-ms",
    "settingcontent-ms",
    "docm",
    "dotm",
    "xlsm",
    "xlsb",
    "xltm",
    "xlam",
    "pptm",
    "ppsm",
    "ppam",
    "appimage",
];

const BENIGN_DECOY_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png",
    "gif", "webp", "mp3", "flac", "wav", "mp4", "mkv", "avi", "mov", "zip", "rar", "7z", "nfo",
    "srt", "sub",
];

const PLAYBACK_MEDIA_EXTS: &[&str] = &[
    "mp4", "mkv", "avi", "mov", "wmv", "webm", "mp3", "flac", "wav", "aac", "ogg", "m4a",
];

const MEDIA_OR_DOC_CONTENT_EXTS: &[&str] = &[
    "mp4", "mkv", "avi", "mov", "wmv", "webm", "mp3", "flac", "wav", "aac", "ogg", "m4a", "jpg",
    "jpeg", "png", "gif", "webp", "pdf", "epub", "mobi", "srt", "sub", "ass", "nfo",
];

const ROUTINE_SOFTWARE_INSTALLER_EXTS: &[&str] = &[
    "exe", "msi", "dmg", "appimage", "dll", "iso", "img", "deb", "rpm", "pkg", "apk", "cab", "app",
];

const MOTW_RISKY_EXTS: &[&str] = &[
    // Executables, installers, scripts, shortcuts.
    "exe",
    "msi",
    "msp",
    "msu",
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "psd1",
    "vbs",
    "vbe",
    "vb",
    "js",
    "jse",
    "ws",
    "wsf",
    "wsh",
    "wsc",
    "sct",
    "scr",
    "pif",
    "com",
    "hta",
    "cpl",
    "msc",
    "reg",
    "lnk",
    "url",
    "scf",
    "jar",
    "dll",
    "chm",
    "hlp",
    "diagcab",
    "application",
    "appref-ms",
    "library-ms",
    "search-ms",
    "searchconnector-ms",
    "settingcontent-ms",
    // App packages (SmartScreen consults the zone before sideloading).
    "msix",
    "msixbundle",
    "appx",
    "appxbundle",
    "appinstaller",
    // Containers: without a zone mark on the container, Windows cannot propagate one to the
    // executables extracted or mounted from it.
    "iso",
    "img",
    "vhd",
    "vhdx",
    "cab",
    "zip",
    "rar",
    "7z",
    "tar",
    "gz",
    "tgz",
    "bz2",
    "xz",
    "zst",
    "wim",
    // Office documents: the zone mark is what triggers Protected View and macro blocking.
    "doc",
    "docx",
    "docm",
    "dot",
    "dotm",
    "rtf",
    "xls",
    "xlsx",
    "xlsm",
    "xlsb",
    "xlt",
    "xltm",
    "xlam",
    "xll",
    "ppt",
    "pptx",
    "pptm",
    "pps",
    "ppsm",
    "ppam",
    "one",
    "pub",
    // Active web content and scriptable documents: without the zone mark a locally opened page or
    // SVG runs script with local-file privileges, and PDF readers skip Protected View/Mode.
    "html",
    "htm",
    "svg",
    "pdf",
];

const OFFENSIVE_TOOL_MARKERS: &[&str] = &[
    "mimikatz",
    "cobaltstrike",
    "cobalt_strike",
    "coinminer",
    "xmrig",
    "meterpreter",
    "metasploit",
    "sliver",
    "brute_ratel",
    "havoc",
    "lazagne",
    "rubeus",
    "bloodhound",
    "sharphound",
    "impacket",
    "infostealer",
    "keylog",
    "stealer",
];

const PUA_CLASS_PREFIXES: &[&str] = &[
    "hacktool:",
    "hacktool.",
    "pua:",
    "pua.",
    "pup:",
    "pup.",
    "risktool:",
    "risktool.",
    "adware:",
    "adware.",
    "softwarebundler:",
    "softwarebundler.",
];

/// Verdict bucket separating likely crack/PUA/packer false positives from high-confidence malware.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanVerdictBucket {
    Clean,
    PuaOrCrack,
    Malware,
    Unavailable,
    Error,
}

/// Availability metadata for the user's local OS antivirus CLI (zero network calls).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalScannerInfo {
    pub available: bool,
    pub engine_name: Option<String>,
}

/// Result of inspecting a downloaded file locally (size, SHA-256, magic-byte mismatch check).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInspectReport {
    pub rel_path: String,
    pub exists: bool,
    pub bytes_on_disk: u64,
    pub sha256_hex: Option<String>,
    pub magic_kind: Option<String>,
    pub magic_mismatch_warning: Option<String>,
    #[serde(default)]
    pub static_warnings: Vec<String>,
}

/// Result of invoking the local OS scanner while requesting no remediation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalScanReport {
    pub rel_path: String,
    pub engine: Option<String>,
    pub bucket: ScanVerdictBucket,
    pub threat_name: Option<String>,
    pub summary: String,
}

/// Detects executable/shortcut magic signatures at the start of a file header.
#[must_use]
pub fn detect_magic_kind(header: &[u8]) -> Option<&'static str> {
    if header.starts_with(b"MZ") {
        return Some("Windows PE Executable (MZ)");
    }
    if header.starts_with(b"\x7fELF") {
        return Some("Linux/Unix ELF Binary");
    }
    if header.starts_with(&WIN_LNK_HEADER) {
        return Some("Windows Shell Link (.lnk)");
    }
    if header.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        return Some("OLE Compound Document");
    }
    if header.starts_with(b"PK\x03\x04") {
        return Some("ZIP Container");
    }
    if header.starts_with(b"MSCF") {
        return Some("Windows Cabinet Archive (CAB)");
    }
    let text = String::from_utf8_lossy(header);
    let trimmed = text.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("[internetshortcut]") || lower.starts_with("[shell]") {
        return Some("Windows Shell Shortcut");
    }
    if lower.starts_with("@echo off")
        || lower.starts_with("powershell ")
        || lower.starts_with("cmd /c")
        || lower.starts_with("mshta ")
    {
        return Some("Windows Batch/Script");
    }
    if lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || lower.starts_with("<script")
    {
        return Some("HTML/Script Content");
    }
    if header.starts_with(b"#!") {
        return Some("Unix Script Shebang (#!)");
    }
    if header.len() >= 4 {
        let first4 = header.get(..4)?;
        if first4 == [0xFE, 0xED, 0xFA, 0xCE]
            || first4 == [0xFE, 0xED, 0xFA, 0xCF]
            || first4 == [0xCE, 0xFA, 0xED, 0xFE]
            || first4 == [0xCF, 0xFA, 0xED, 0xFE]
            || first4 == [0xCA, 0xFE, 0xBA, 0xBE]
        {
            return Some("Mach-O / Java Binary");
        }
    }
    None
}

/// Checks whether a file claiming a benign media/document/archive extension actually begins with
/// executable, shortcut, or script magic bytes.
#[must_use]
pub fn check_magic_extension_mismatch(rel_path: &str, header: &[u8]) -> Option<String> {
    let normalized = rel_path.trim_end_matches(['.', ' ']);
    let ext = Path::new(normalized)
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)?;
    if !BENIGN_MEDIA_OR_DOC_EXTS.contains(&ext.as_str()) {
        return None;
    }
    let kind = detect_magic_kind(header)?;
    if (kind == "OLE Compound Document" && ["doc", "xls", "ppt"].contains(&ext.as_str()))
        || (kind == "ZIP Container"
            && ["zip", "docx", "xlsx", "pptx", "epub"].contains(&ext.as_str()))
    {
        return None;
    }
    Some(format!(
        "Extension .{ext} claims media/document/archive content, but file header is {kind}"
    ))
}

fn clean_normalized_extension(rel_path: &str) -> Option<String> {
    let normalized = rel_path.trim_end_matches(['.', ' ']);
    Path::new(normalized)
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
}

/// Per-file risk classification surfaced alongside torrent file listings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilenameRiskLevel {
    Safe,
    RoutineSoftware,
    HighRisk,
}

/// Overall payload profile inferred from file types and byte sizes (never from torrent title words).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TorrentSafetyProfile {
    Media,
    Software,
    Mixed,
}

/// Canonical filename safety classification emitted by [`inspect_filename_safety`] and
/// [`classify_torrent_files`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilenameSafetyVerdict {
    pub safe_display_name: String,
    pub has_dangerous_extension: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_extension: Option<String>,
    pub has_double_extension_spoof: bool,
    pub has_bidi_override: bool,
    pub is_flagged: bool,
    pub risk_level: FilenameRiskLevel,
    pub default_selected: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

/// Returns `true` when `rel_path` carries an executable, script, shortcut, or disk-image
/// extension that should receive Windows Mark-of-the-Web (`Zone.Identifier` ZoneId 3) on completion.
#[must_use]
pub fn is_motw_risky_extension(rel_path: &str) -> bool {
    clean_normalized_extension(rel_path).is_some_and(|ext| {
        DANGEROUS_FILENAME_EXTS.contains(&ext.as_str()) || MOTW_RISKY_EXTS.contains(&ext.as_str())
    })
}

const fn describe_bidi_control(ch: char) -> Option<&'static str> {
    match ch {
        '\u{061C}' => Some("ALM"),
        '\u{200B}' => Some("ZWSP"),
        '\u{200C}' => Some("ZWNJ"),
        '\u{200D}' => Some("ZWJ"),
        '\u{200E}' => Some("LRM"),
        '\u{200F}' => Some("RLM"),
        '\u{202A}' => Some("LRE"),
        '\u{202B}' => Some("RLE"),
        '\u{202C}' => Some("PDF"),
        '\u{202D}' => Some("LRO"),
        '\u{202E}' => Some("RLO"),
        '\u{2060}' => Some("WJ"),
        '\u{2066}' => Some("LRI"),
        '\u{2067}' => Some("RLI"),
        '\u{2068}' => Some("FSI"),
        '\u{2069}' => Some("PDI"),
        '\u{FEFF}' => Some("BOM"),
        _ => None,
    }
}

fn reveal_bidi_and_strip(raw: &str) -> (String, String, Vec<String>) {
    let mut safe_display = String::with_capacity(raw.len());
    let mut stripped = String::with_capacity(raw.len());
    let mut bidi_codes = Vec::new();
    for ch in raw.chars() {
        if let Some(label) = describe_bidi_control(ch) {
            let code = format!("U+{:04X}", u32::from(ch));
            safe_display.push('[');
            safe_display.push_str(&code);
            safe_display.push(':');
            safe_display.push_str(label);
            safe_display.push(']');
            bidi_codes.push(code);
        } else {
            safe_display.push(ch);
            stripped.push(ch);
        }
    }
    (safe_display, stripped, bidi_codes)
}

fn extract_stripped_lower_ext(raw_path: &str) -> Option<String> {
    let (_, stripped, _) = reveal_bidi_and_strip(raw_path);
    let clean = stripped.trim_end_matches(|c: char| c.is_whitespace() || c == '.');
    let seg = clean.rsplit(['/', '\\']).next().unwrap_or("");
    let dot_idx = seg.rfind('.')?;
    if dot_idx == 0 || dot_idx.saturating_add(1) >= seg.len() {
        return None;
    }
    Some(
        seg.get(dot_idx.saturating_add(1)..)
            .unwrap_or("")
            .to_ascii_lowercase(),
    )
}

/// Inspects a filename or relative torrent path for dangerous extensions, double-extension
/// spoofing (even with trailing dots/spaces), and invisible Unicode BiDi/zero-width overrides.
#[must_use]
pub fn inspect_filename_safety(raw_path: &str) -> FilenameSafetyVerdict {
    let (safe_display_name, stripped, bidi_codes) = reveal_bidi_and_strip(raw_path);
    let basename_raw = stripped.rsplit(['/', '\\']).next().unwrap_or("");
    let basename = basename_raw.trim_end_matches(|c: char| c.is_whitespace() || c == '.');
    let parts: Vec<&str> = basename.split('.').filter(|p| !p.is_empty()).collect();

    let last_ext = if parts.len() >= 2 {
        parts.last().map(|s| s.to_ascii_lowercase())
    } else {
        None
    };
    let prev_ext = if parts.len() >= 3 {
        parts
            .get(parts.len().saturating_sub(2))
            .map(|s| s.to_ascii_lowercase())
    } else {
        None
    };

    let has_dangerous_extension = last_ext
        .as_deref()
        .is_some_and(|ext| DANGEROUS_FILENAME_EXTS.contains(&ext));
    let has_double_extension_spoof = has_dangerous_extension
        && parts.len() >= 3
        && prev_ext
            .as_deref()
            .is_some_and(|ext| BENIGN_DECOY_EXTS.contains(&ext) || ext.len() <= 5);
    let has_bidi_override = !bidi_codes.is_empty();

    let mut reasons = Vec::new();
    if has_bidi_override {
        reasons.push(format!(
            "Contains Unicode BiDi directional control ({})",
            bidi_codes.join(", ")
        ));
    }
    if has_double_extension_spoof
        && let (Some(prev), Some(last)) = (prev_ext.as_deref(), last_ext.as_deref())
    {
        reasons.push(format!(
            "Double-extension spoofing detected (.{prev}.{last})"
        ));
    } else if has_dangerous_extension && let Some(last) = last_ext.as_deref() {
        reasons.push(format!("Executable or script extension (.{last})"));
    }

    let is_flagged = has_dangerous_extension || has_double_extension_spoof || has_bidi_override;
    let matched_extension = if has_dangerous_extension {
        last_ext.map(|ext| format!(".{ext}"))
    } else {
        None
    };

    FilenameSafetyVerdict {
        safe_display_name,
        has_dangerous_extension,
        matched_extension,
        has_double_extension_spoof,
        has_bidi_override,
        is_flagged,
        risk_level: if is_flagged {
            FilenameRiskLevel::HighRisk
        } else {
            FilenameRiskLevel::Safe
        },
        default_selected: !is_flagged,
        reasons,
    }
}

/// Classifies all non-pad torrent files together using byte-weighted media/software ratios
/// (ignoring torrent title keywords so attackers cannot hide executables in a media drop).
#[must_use]
pub fn classify_torrent_files(
    files: &[(&str, u64)],
) -> (TorrentSafetyProfile, Vec<FilenameSafetyVerdict>) {
    let mut media_count = 0_usize;
    let mut playback_media_count = 0_usize;
    let mut software_count = 0_usize;
    let mut playback_bytes = 0_u128;
    let mut total_bytes = 0_u128;

    let mut verdicts = Vec::with_capacity(files.len());
    for &(rel_path, length) in files {
        let verdict = inspect_filename_safety(rel_path);
        verdicts.push(verdict);

        if length > 0 {
            total_bytes = total_bytes.saturating_add(u128::from(length));
        }
        let Some(ext) = extract_stripped_lower_ext(rel_path) else {
            continue;
        };
        let ext_str = ext.as_str();
        if MEDIA_OR_DOC_CONTENT_EXTS.contains(&ext_str) {
            media_count = media_count.saturating_add(1);
            if PLAYBACK_MEDIA_EXTS.contains(&ext_str) {
                playback_media_count = playback_media_count.saturating_add(1);
                if length > 0 {
                    playback_bytes = playback_bytes.saturating_add(u128::from(length));
                }
            }
        } else if DANGEROUS_FILENAME_EXTS.contains(&ext_str)
            || matches!(ext_str, "bin" | "cue" | "pak" | "vpk")
        {
            software_count = software_count.saturating_add(1);
        }
    }

    let media_dominates_bytes = total_bytes > 0 && playback_bytes.saturating_mul(2) >= total_bytes;
    let profile = if media_dominates_bytes
        || (playback_media_count > 0 && software_count <= playback_media_count)
        || (media_count > 0 && software_count <= 1)
    {
        TorrentSafetyProfile::Media
    } else if software_count > media_count {
        TorrentSafetyProfile::Software
    } else {
        TorrentSafetyProfile::Mixed
    };

    for verdict in &mut verdicts {
        if !verdict.is_flagged {
            continue;
        }
        let ext_bare = verdict
            .matched_extension
            .as_deref()
            .map(|e| e.trim_start_matches('.'));
        let is_routine_installer =
            ext_bare.is_some_and(|e| ROUTINE_SOFTWARE_INSTALLER_EXTS.contains(&e));
        let high_risk = verdict.has_bidi_override
            || verdict.has_double_extension_spoof
            || !is_routine_installer
            || profile == TorrentSafetyProfile::Media;
        verdict.risk_level = if high_risk {
            FilenameRiskLevel::HighRisk
        } else {
            FilenameRiskLevel::RoutineSoftware
        };
        verdict.default_selected = false;
    }

    (profile, verdicts)
}

fn collect_ascii_and_utf16_strings(sample: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for &b in sample {
        if (0x20..=0x7E).contains(&b) {
            cur.push(char::from(b));
        } else {
            if cur.len() >= 4 {
                out.push(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 4 {
        out.push(cur);
    }

    let mut wide_cur = String::new();
    for &[lo, hi] in sample.as_chunks::<2>().0 {
        if hi == 0x00 && (0x20..=0x7E).contains(&lo) {
            wide_cur.push(char::from(lo));
        } else {
            if wide_cur.len() >= 4 {
                out.push(wide_cur.clone());
            }
            wide_cur.clear();
        }
    }
    if wide_cur.len() >= 4 {
        out.push(wide_cur);
    }
    out
}

fn contains_unc_path(lower: &str) -> bool {
    let mut rest = lower;
    while let Some(pos) = rest.find("\\\\") {
        let after = rest.get(pos.saturating_add(2)..).unwrap_or("");
        if after
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '.')
        {
            return true;
        }
        rest = after;
    }
    false
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Runs Tier-1 zero-network static checks against the leading bytes of a downloaded file:
/// `.lnk` command/UNC launchers, `.url`/`.scf` remote icon/action targets, OLE VBA macros, and
/// ZIP local-header decompression bomb ratios.
#[must_use]
pub fn inspect_static_threats(rel_path: &str, sample: &[u8], file_len: u64) -> Vec<String> {
    let mut warnings = Vec::new();
    if sample.is_empty() {
        return warnings;
    }

    let ext = clean_normalized_extension(rel_path).unwrap_or_default();

    // 1. Windows Shortcut (.lnk) target/argument inspection (ASCII + UTF-16LE).
    if ext == "lnk" || sample.starts_with(&WIN_LNK_HEADER) {
        let strings_lower = collect_ascii_and_utf16_strings(sample)
            .join("\n")
            .to_ascii_lowercase();
        let suspicious_exec = [
            "powershell",
            "pwsh",
            "cmd.exe",
            "cmd /c",
            "mshta",
            "wscript",
            "cscript",
            "regsvr32",
            "rundll32",
            "certutil",
            "bitsadmin",
            "-encodedcommand",
            "-enc ",
            "http://",
            "https://",
        ]
        .iter()
        .find(|marker| strings_lower.contains(**marker));
        if let Some(marker) = suspicious_exec {
            warnings.push(format!(
                "Windows shortcut (.lnk) embeds suspicious launch/network target '{marker}'"
            ));
        } else if contains_unc_path(&strings_lower) {
            warnings.push(
                "Windows shortcut (.lnk) references a remote UNC share (\\\\host\\...)".to_owned(),
            );
        }
    }

    // 2. .url / .scf remote IconFile or dangerous URI handler check (skip 128 KiB UTF-8/lowercase
    // allocation on binary/non-shortcut files unless magic header or extension matches).
    if ext == "url"
        || ext == "scf"
        || contains_ascii_ci(sample, b"[internetshortcut]")
        || contains_ascii_ci(sample, b"[shell]")
    {
        let text_lossy = String::from_utf8_lossy(sample);
        for line in text_lossy.lines() {
            let trimmed = line.trim();
            let lower_line = trimmed.to_ascii_lowercase();
            if let Some(icon_val) = lower_line.strip_prefix("iconfile=") {
                let v = icon_val.trim();
                if v.starts_with("\\\\") || v.starts_with("http://") || v.starts_with("https://") {
                    warnings.push(
                        "Shortcut defines a remote IconFile target (NTLM/web tracking leak risk)"
                            .to_owned(),
                    );
                    break;
                }
            } else if let Some(url_val) = lower_line.strip_prefix("url=") {
                let v = url_val.trim();
                if v.starts_with("file:")
                    || v.starts_with("\\\\")
                    || v.starts_with("javascript:")
                    || v.starts_with("ms-msdt:")
                {
                    warnings.push(format!(
                        "Internet shortcut uses local/script URI target ({v})"
                    ));
                    break;
                }
            }
        }
    }

    // 3. OLE Compound Document embedded VBA macro stream check.
    if sample.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        let strings = collect_ascii_and_utf16_strings(sample).join("\n");
        let lower_strings = strings.to_ascii_lowercase();
        if lower_strings.contains("_vba_project")
            || lower_strings.contains("vba")
            || lower_strings.contains("macros")
            || lower_strings.contains("autoopen")
            || lower_strings.contains("autoexec")
        {
            warnings
                .push("OLE compound document contains embedded VBA macro indicators".to_owned());
        }
    }

    // 4. ZIP container local-header expansion ratio (decompression bomb guard).
    if sample.starts_with(b"PK\x03\x04") {
        let mut cursor = 0_usize;
        let mut total_uncompressed: u64 = 0;
        let mut total_compressed: u64 = 0;
        let mut entries_checked: usize = 0;
        let mut suspicious_ratio = false;

        while cursor.saturating_add(30) <= sample.len() && entries_checked < 64 {
            let sig = sample.get(cursor..cursor.saturating_add(4)).unwrap_or(&[]);
            if sig != b"PK\x03\x04" {
                break;
            }
            let comp_bytes = sample
                .get(cursor.saturating_add(18)..cursor.saturating_add(22))
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .map_or(0_u64, |b| u64::from(u32::from_le_bytes(b)));
            let uncomp_bytes = sample
                .get(cursor.saturating_add(22)..cursor.saturating_add(26))
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .map_or(0_u64, |b| u64::from(u32::from_le_bytes(b)));
            let name_len = sample
                .get(cursor.saturating_add(26)..cursor.saturating_add(28))
                .and_then(|s| <[u8; 2]>::try_from(s).ok())
                .map_or(0_usize, |b| usize::from(u16::from_le_bytes(b)));
            let extra_len = sample
                .get(cursor.saturating_add(28)..cursor.saturating_add(30))
                .and_then(|s| <[u8; 2]>::try_from(s).ok())
                .map_or(0_usize, |b| usize::from(u16::from_le_bytes(b)));

            if uncomp_bytes >= ZIP_BOMB_MIN_ENTRY_BYTES
                && uncomp_bytes
                    .checked_div(comp_bytes)
                    .is_none_or(|ratio| ratio >= ZIP_BOMB_RATIO)
            {
                suspicious_ratio = true;
                break;
            }
            total_compressed = total_compressed.saturating_add(comp_bytes);
            total_uncompressed = total_uncompressed.saturating_add(uncomp_bytes);
            entries_checked = entries_checked.saturating_add(1);

            let header_end = cursor
                .saturating_add(30)
                .saturating_add(name_len)
                .saturating_add(extra_len);
            let comp_usize = usize::try_from(comp_bytes).unwrap_or(usize::MAX);
            let Some(next) = header_end.checked_add(comp_usize) else {
                break;
            };
            if next <= cursor || next > sample.len() {
                break;
            }
            cursor = next;
        }

        let effective_base = file_len.max(total_compressed).max(1);
        if suspicious_ratio
            || (total_uncompressed >= ZIP_BOMB_MIN_TOTAL_BYTES
                && total_uncompressed
                    .checked_div(effective_base)
                    .is_some_and(|ratio| ratio >= ZIP_BOMB_RATIO))
        {
            warnings.push(
                "ZIP archive declares extreme expansion ratio (potential decompression bomb)"
                    .to_owned(),
            );
        }
    }

    warnings
}

/// Streams a local file to compute its SHA-256 digest and verify magic-byte consistency.
/// Refuses symlinks so untrusted links cannot redirect reads outside the torrent directory.
pub fn inspect_local_file(path: &Path, rel_path: &str) -> Result<FileInspectReport, String> {
    let meta = match symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FileInspectReport {
                rel_path: rel_path.to_owned(),
                exists: false,
                bytes_on_disk: 0,
                sha256_hex: None,
                magic_kind: None,
                magic_mismatch_warning: None,
                static_warnings: Vec::new(),
            });
        }
        Err(err) => return Err(format!("failed to stat local file: {err}")),
    };
    if meta.file_type().is_symlink() {
        return Err("refusing to inspect symbolic link".to_owned());
    }
    if !meta.is_file() {
        return Err("target path is not a regular file".to_owned());
    }

    let file = File::open(path).map_err(|e| format!("failed to open local file: {e}"))?;
    inspect_open_file(file, rel_path, MAX_INSPECT_HASH_BYTES, MAX_INSPECT_DURATION)
}

/// Inspects only the leading `64 KiB` of a confined file for magic-byte mismatches and
/// Tier-1 static traps without hashing the entire file (sub-millisecond even on multi-GB media).
pub fn inspect_confined_file_static_only(
    root: &Path,
    rel_path: &str,
) -> Result<Vec<String>, String> {
    let (mut file, _) = match bt_disk::path::open_confined_file(root, rel_path, false, false) {
        Ok(ok) => ok,
        Err(DiskError::MissingFiles(_)) => return Ok(Vec::new()),
        Err(err) => return Err(format!("confined static inspection rejected: {err}")),
    };
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut sample = Vec::with_capacity(
        STATIC_SAMPLE_BYTES.min(usize::try_from(file_len).unwrap_or(STATIC_SAMPLE_BYTES)),
    );
    let mut chunk = [0_u8; 8192];
    while sample.len() < STATIC_SAMPLE_BYTES {
        let want = chunk
            .len()
            .min(STATIC_SAMPLE_BYTES.saturating_sub(sample.len()));
        let Some(dst) = chunk.get_mut(..want) else {
            break;
        };
        let n = file
            .read(dst)
            .map_err(|e| format!("failed to read static sample: {e}"))?;
        if n == 0 {
            break;
        }
        if let Some(slice) = dst.get(..n) {
            sample.extend_from_slice(slice);
        }
    }
    let header = sample
        .get(..MAGIC_HEADER_BYTES.min(sample.len()))
        .unwrap_or(&[]);
    let mut warnings = Vec::new();
    if let Some(mismatch) = check_magic_extension_mismatch(rel_path, header) {
        warnings.push(mismatch);
    }
    warnings.extend(inspect_static_threats(rel_path, &sample, file_len));
    Ok(warnings)
}

/// Maximum file bytes SHA-256 hashed synchronously during `inspect_confined_file` (`64 MiB`).
pub const MAX_INSPECT_HASH_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum wall-clock time spent reading/hashing during `inspect_confined_file` (`3 s`).
pub const MAX_INSPECT_DURATION: std::time::Duration = std::time::Duration::from_secs(3);

/// Opens a torrent file through the disk layer's handle-pinned confinement guard before hashing
/// up to [`MAX_INSPECT_HASH_BYTES`] / [`MAX_INSPECT_DURATION`].
pub fn inspect_confined_file(root: &Path, rel_path: &str) -> Result<FileInspectReport, String> {
    inspect_confined_file_bounded(root, rel_path, MAX_INSPECT_HASH_BYTES, MAX_INSPECT_DURATION)
}

/// Opens a torrent file through the disk layer's handle-pinned confinement guard with explicit
/// byte and time ceilings so `POST /torrents/{id}/inspect/{idx}` cannot pin semaphore permits.
pub fn inspect_confined_file_bounded(
    root: &Path,
    rel_path: &str,
    max_hash_bytes: u64,
    max_duration: std::time::Duration,
) -> Result<FileInspectReport, String> {
    let file = match bt_disk::path::open_confined_file(root, rel_path, false, false) {
        Ok((file, _)) => file,
        Err(DiskError::MissingFiles(_)) => {
            return Ok(FileInspectReport {
                rel_path: rel_path.to_owned(),
                exists: false,
                bytes_on_disk: 0,
                sha256_hex: None,
                magic_kind: None,
                magic_mismatch_warning: None,
                static_warnings: Vec::new(),
            });
        }
        Err(err) => return Err(format!("confined file open rejected: {err}")),
    };
    inspect_open_file(file, rel_path, max_hash_bytes, max_duration)
}

fn inspect_open_file(
    mut file: File,
    rel_path: &str,
    max_hash_bytes: u64,
    max_duration: std::time::Duration,
) -> Result<FileInspectReport, String> {
    let bytes_on_disk = file
        .metadata()
        .map_err(|e| format!("failed to stat local file: {e}"))?
        .len();
    let started = std::time::Instant::now();
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; READ_CHUNK_BYTES];
    let mut static_sample = Vec::with_capacity(STATIC_SAMPLE_BYTES);
    let mut bytes_hashed: u64 = 0;
    let mut hash_skipped_reason: Option<String> = None;

    if bytes_on_disk > max_hash_bytes {
        // Read only the bounded header sample for magic/static inspection on oversized files.
        let buf_len = buf.len();
        while static_sample.len() < STATIC_SAMPLE_BYTES {
            let need = STATIC_SAMPLE_BYTES.saturating_sub(static_sample.len());
            let Some(dst) = buf.get_mut(..need.min(buf_len)) else {
                break;
            };
            let n = file
                .read(dst)
                .map_err(|e| format!("failed to read local file sample: {e}"))?;
            if n == 0 {
                break;
            }
            if let Some(slice) = dst.get(..n) {
                static_sample.extend_from_slice(slice);
            }
        }
        hash_skipped_reason = Some(format!(
            "SHA-256 skipped: file size ({bytes_on_disk} B) exceeds inspection cap ({max_hash_bytes} B)"
        ));
    } else {
        loop {
            if started.elapsed() >= max_duration {
                hash_skipped_reason = Some(format!(
                    "SHA-256 truncated: inspection exceeded {}ms time cap",
                    max_duration.as_millis()
                ));
                break;
            }
            let remaining_cap = max_hash_bytes.saturating_sub(bytes_hashed);
            if remaining_cap == 0 {
                hash_skipped_reason = Some(format!(
                    "SHA-256 truncated: read exceeded {max_hash_bytes} B inspection cap"
                ));
                break;
            }
            let to_read = usize::try_from(remaining_cap)
                .unwrap_or(buf.len())
                .min(buf.len());
            let Some(dst) = buf.get_mut(..to_read) else {
                break;
            };
            let n = file
                .read(dst)
                .map_err(|e| format!("failed to read local file: {e}"))?;
            if n == 0 {
                break;
            }
            let slice = dst.get(..n).unwrap_or(&[]);
            if static_sample.len() < STATIC_SAMPLE_BYTES {
                let need = STATIC_SAMPLE_BYTES
                    .saturating_sub(static_sample.len())
                    .min(n);
                if let Some(sample_part) = slice.get(..need) {
                    static_sample.extend_from_slice(sample_part);
                }
            }
            hasher.update(slice);
            bytes_hashed = bytes_hashed.saturating_add(u64::try_from(n).unwrap_or(0));
        }
    }

    let sha256_hex = if hash_skipped_reason.is_some() {
        None
    } else {
        let digest: [u8; 32] = hasher.finalize().into();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        Some(hex)
    };

    let header = static_sample
        .get(..MAGIC_HEADER_BYTES.min(static_sample.len()))
        .unwrap_or(&[]);
    let magic_kind = detect_magic_kind(header).map(str::to_owned);
    let magic_mismatch_warning = check_magic_extension_mismatch(rel_path, header);
    let mut static_warnings = inspect_static_threats(rel_path, &static_sample, bytes_on_disk);
    if let Some(reason) = hash_skipped_reason {
        static_warnings.push(reason);
    }

    Ok(FileInspectReport {
        rel_path: rel_path.to_owned(),
        exists: true,
        bytes_on_disk,
        sha256_hex,
        magic_kind,
        magic_mismatch_warning,
        static_warnings,
    })
}

#[cfg(test)]
#[path = "scanner_audit_tests.rs"]
mod audit_tests;

/// Outcome counts from applying OS Mark-of-the-Web metadata to a batch of files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MotwBatchOutcome {
    pub stamped: usize,
    pub unsupported: usize,
    pub failed: usize,
}

enum MotwFileStatus {
    Stamped,
    Missing,
    Unsupported,
}

/// Applies OS Mark-of-the-Web metadata to every risky file of a torrent under `root` and returns
/// detailed stamped, unsupported-volume, and error counts.
pub fn apply_mark_of_the_web_batch(root: &Path, rel_paths: &[String]) -> MotwBatchOutcome {
    if !root.is_dir() {
        return MotwBatchOutcome::default();
    }
    let mut outcome = MotwBatchOutcome::default();
    for rel in rel_paths {
        match apply_mark_of_the_web_status(root, rel) {
            Ok(MotwFileStatus::Stamped) => outcome.stamped = outcome.stamped.saturating_add(1),
            Ok(MotwFileStatus::Unsupported) => {
                outcome.unsupported = outcome.unsupported.saturating_add(1);
            }
            Ok(MotwFileStatus::Missing) => {}
            Err(_) => outcome.failed = outcome.failed.saturating_add(1),
        }
    }
    outcome
}

/// Re-applies Mark-of-the-Web to every risky file of a torrent under `root` and returns how many
/// files were stamped. Used after a storage move: a cross-volume move copies file data only, so
/// the `Zone.Identifier` stream written at completion does not follow the file.
pub fn apply_mark_of_the_web_to_files(root: &Path, rel_paths: &[String]) -> usize {
    apply_mark_of_the_web_batch(root, rel_paths).stamped
}

/// Applies URL-free Mark-of-the-Web metadata (`Zone.Identifier` ADS with `ZoneId=3` on Windows;
/// URL-free `com.apple.quarantine` on macOS) to a confined regular file.
/// Returns `Ok(true)` if written, `Ok(false)` on missing files or unsupported OS/FS.
pub fn apply_mark_of_the_web_confined(root: &Path, rel_path: &str) -> Result<bool, String> {
    Ok(matches!(
        apply_mark_of_the_web_status(root, rel_path)?,
        MotwFileStatus::Stamped
    ))
}

fn apply_mark_of_the_web_status(root: &Path, rel_path: &str) -> Result<MotwFileStatus, String> {
    // Enforce strict path confinement (no traversal, symlinks, reparse points, or ADS colons).
    match bt_disk::path::open_confined_file(root, rel_path, false, false) {
        Ok(_) => {}
        Err(DiskError::MissingFiles(_)) => return Ok(MotwFileStatus::Missing),
        Err(err) => return Err(format!("confined MOTW preflight rejected: {err}")),
    }

    let root_canon = bt_disk::path::canonicalize_save_root(root, false)
        .map_err(|e| format!("failed to canonicalize root for MOTW: {e}"))?;
    let segments = bt_disk::path::validate_relative_path(rel_path)
        .map_err(|e| format!("invalid relative path for MOTW: {e}"))?;
    let mut target_path = root_canon;
    for seg in segments {
        target_path.push(seg);
    }

    match bt_sys::fs::apply_url_free_motw(&target_path) {
        Ok(true) => Ok(MotwFileStatus::Stamped),
        Ok(false) => Ok(MotwFileStatus::Unsupported),
        Err(e) => Err(format!("failed to apply URL-free MOTW: {e}")),
    }
}

/// Checks well-known OS paths for a local antivirus CLI without spawning any processes.
#[must_use]
pub fn detect_local_scanner_path() -> Option<(PathBuf, &'static str)> {
    #[cfg(windows)]
    {
        if let Ok(pf) = bt_sys::process::known_program_files_dir() {
            let candidate = pf.join("Windows Defender").join("MpCmdRun.exe");
            if candidate.is_file() {
                return Some((candidate, "Windows Defender"));
            }
        }
        let fallback = PathBuf::from(r"C:\Program Files\Windows Defender\MpCmdRun.exe");
        if fallback.is_file() {
            return Some((fallback, "Windows Defender"));
        }
        None
    }
    #[cfg(unix)]
    {
        for p in [
            "/usr/bin/clamdscan",
            "/usr/local/bin/clamdscan",
            "/opt/homebrew/bin/clamdscan",
        ] {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some((pb, "ClamAV (clamdscan)"));
            }
        }
        for p in [
            "/usr/bin/clamscan",
            "/usr/local/bin/clamscan",
            "/opt/homebrew/bin/clamscan",
        ] {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some((pb, "ClamAV (clamscan)"));
            }
        }
        None
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

/// Returns public availability metadata for the local OS scanner.
#[must_use]
pub fn detect_local_scanner() -> LocalScannerInfo {
    match detect_local_scanner_path() {
        Some((_, name)) => LocalScannerInfo {
            available: true,
            engine_name: Some(name.to_owned()),
        },
        None => LocalScannerInfo {
            available: false,
            engine_name: None,
        },
    }
}

/// Separates likely crack/PUA/packer alerts from high-confidence malware families.
#[must_use]
pub fn classify_scanner_threat(threat_name: &str) -> ScanVerdictBucket {
    let lower = threat_name.to_ascii_lowercase();
    if [
        "trojan", "ransom", "virus", "worm", "backdoor", "exploit", "spyware", "rootkit", "dropper",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
        || OFFENSIVE_TOOL_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
    {
        ScanVerdictBucket::Malware
    } else if PUA_CLASS_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        ScanVerdictBucket::PuaOrCrack
    } else {
        ScanVerdictBucket::Malware
    }
}

/// Parses threat label lines emitted by `MpCmdRun.exe -Scan -ScanType 3`.
#[must_use]
pub fn parse_defender_threat(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Threat")
            .and_then(|s| s.trim_start().strip_prefix(':'))
        {
            let name = rest.trim();
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
        if let Some(rest) = trimmed
            .strip_prefix("Threat Name")
            .and_then(|s| s.trim_start().strip_prefix(':'))
        {
            let name = rest.trim();
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    None
}

/// Parses `<path>: <ThreatName> FOUND` lines emitted by ClamAV.
#[must_use]
pub fn parse_clamav_threat(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(before_found) = trimmed.strip_suffix("FOUND") {
            let without_suffix = before_found.trim_end();
            if let Some((_, threat)) = without_suffix.rsplit_once(':') {
                let name = threat.trim();
                if !name.is_empty() {
                    return Some(name.to_owned());
                }
            }
        }
    }
    None
}

/// Requests an AV scan without remediation (`-DisableRemediation` on Windows Defender) on `path`.
/// Does not invoke a shell or initiate network traffic; OS policy may override remediation flags.
pub fn scan_local_file_non_destructive(path: &Path, rel_path: &str) -> LocalScanReport {
    scan_local_file_with_runner(path, rel_path, &DirectExecRunner)
}

/// Requests a non-destructive AV scan on `path` through the supplied [`ExecRunner`].
pub fn scan_local_file_with_runner(
    path: &Path,
    rel_path: &str,
    runner: &dyn ExecRunner,
) -> LocalScanReport {
    let meta = match symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return LocalScanReport {
                rel_path: rel_path.to_owned(),
                engine: None,
                bucket: ScanVerdictBucket::Error,
                threat_name: None,
                summary: "File has not been written to disk yet.".to_owned(),
            };
        }
        Err(err) => {
            return LocalScanReport {
                rel_path: rel_path.to_owned(),
                engine: None,
                bucket: ScanVerdictBucket::Error,
                threat_name: None,
                summary: format!("Failed to inspect path before scanning: {err}"),
            };
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return LocalScanReport {
            rel_path: rel_path.to_owned(),
            engine: None,
            bucket: ScanVerdictBucket::Error,
            threat_name: None,
            summary: "Refusing to scan non-regular or symlink file.".to_owned(),
        };
    }

    let Some((engine_path, engine_name)) = detect_local_scanner_path() else {
        return LocalScanReport {
            rel_path: rel_path.to_owned(),
            engine: None,
            bucket: ScanVerdictBucket::Unavailable,
            threat_name: None,
            summary:
                "No local OS scanner CLI detected (MpCmdRun.exe / clamscan); Tier 1 static checks & local SHA-256 remain active."
                    .to_owned(),
        };
    };

    let path_str = path.to_string_lossy().into_owned();
    let argv = if engine_name == "Windows Defender" {
        vec![
            "-Scan".to_owned(),
            "-ScanType".to_owned(),
            "3".to_owned(),
            "-File".to_owned(),
            path_str,
            "-DisableRemediation".to_owned(),
        ]
    } else {
        vec![
            "--no-summary".to_owned(),
            "--infected".to_owned(),
            "--".to_owned(),
            path_str,
        ]
    };

    let req = ExecRequest {
        program: engine_path,
        argv,
        cwd: None,
        allow_script_wrappers: false,
        env_allowlist: Vec::new(),
        timeout_ms: u64::try_from(SCAN_TIMEOUT.as_millis()).unwrap_or(60_000),
        max_stdout_bytes: MAX_SCANNER_OUTPUT_BYTES,
        max_stderr_bytes: MAX_SCANNER_OUTPUT_BYTES,
    };

    let res = match runner.run(&req) {
        Ok(r) => r,
        Err(err) => {
            return LocalScanReport {
                rel_path: rel_path.to_owned(),
                engine: Some(engine_name.to_owned()),
                bucket: ScanVerdictBucket::Error,
                threat_name: None,
                summary: format!("Failed to launch {engine_name}: {err}"),
            };
        }
    };

    if res.timed_out {
        return LocalScanReport {
            rel_path: rel_path.to_owned(),
            engine: Some(engine_name.to_owned()),
            bucket: ScanVerdictBucket::Error,
            threat_name: None,
            summary: "Local scan timed out after 60 seconds".to_owned(),
        };
    }

    let stdout_str = String::from_utf8_lossy(&res.stdout);
    let stderr_str = String::from_utf8_lossy(&res.stderr);
    let combined = format!("{stdout_str}\n{stderr_str}");

    let exit_code = res.exit_code;
    let threat = if engine_name == "Windows Defender" {
        parse_defender_threat(&combined)
    } else {
        parse_clamav_threat(&combined)
    };

    // Defender returns exit code 2 when threats are found; ClamAV returns 1.
    let found_code = if engine_name == "Windows Defender" {
        exit_code == Some(2)
    } else {
        exit_code == Some(1)
    };

    if let Some(threat_name) = threat {
        let bucket = classify_scanner_threat(&threat_name);
        let summary = match bucket {
            ScanVerdictBucket::PuaOrCrack => format!(
                "{engine_name} flagged '{threat_name}' (HackTool/PUA/packer — common in cracks & repacks). Scan requested without remediation; verify source before running."
            ),
            _ => format!(
                "{engine_name} detected malware '{threat_name}'. Scan requested without remediation; do not execute unless you explicitly trust it."
            ),
        };
        return LocalScanReport {
            rel_path: rel_path.to_owned(),
            engine: Some(engine_name.to_owned()),
            bucket,
            threat_name: Some(threat_name),
            summary,
        };
    }

    if found_code {
        return LocalScanReport {
            rel_path: rel_path.to_owned(),
            engine: Some(engine_name.to_owned()),
            bucket: ScanVerdictBucket::Malware,
            threat_name: None,
            summary: format!(
                "{engine_name} reported a detection (exit code {exit_code:?}). Scan requested without remediation."
            ),
        };
    }

    if exit_code == Some(0) {
        return LocalScanReport {
            rel_path: rel_path.to_owned(),
            engine: Some(engine_name.to_owned()),
            bucket: ScanVerdictBucket::Clean,
            threat_name: None,
            summary: format!("{engine_name}: No threats found."),
        };
    }

    LocalScanReport {
        rel_path: rel_path.to_owned(),
        engine: Some(engine_name.to_owned()),
        bucket: ScanVerdictBucket::Error,
        threat_name: None,
        summary: format!(
            "{engine_name} exited unexpectedly (code {exit_code:?}): {}",
            combined.lines().next().unwrap_or("unknown error").trim()
        ),
    }
}

struct TempScanSnapshot {
    path: PathBuf,
    /// Per-scan directory created exclusively for this snapshot; removed with it.
    dir: PathBuf,
}

impl Drop for TempScanSnapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Attempts allowed to find an unused per-scan directory name before giving up.
const SCAN_DIR_CREATE_ATTEMPTS: u32 = 8;

/// Creates `base/name` as a brand-new directory (owner-only on Unix).
///
/// The creation is deliberately non-recursive: it fails with `AlreadyExists` when *anything*
/// (a directory, a file, or a symlink planted by another local user) already occupies the path,
/// so a snapshot is never written into a directory this process did not just create.
fn create_exclusive_scan_dir(base: &Path, name: &str) -> std::io::Result<PathBuf> {
    let dir = base.join(name);
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    builder.create(&dir)?;
    Ok(dir)
}

fn create_fresh_scan_dir(base: &Path) -> Result<PathBuf, String> {
    let mut last_err = String::from("no attempt made");
    for _ in 0..SCAN_DIR_CREATE_ATTEMPTS {
        let nonce = SNAPSHOT_NONCE.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        let name = format!("diskrete-scan-{}-{ts}-{nonce}", std::process::id());
        match create_exclusive_scan_dir(base, &name) {
            Ok(dir) => return Ok(dir),
            Err(err) => last_err = err.to_string(),
        }
    }
    Err(format!(
        "failed to create exclusive scan staging dir: {last_err}"
    ))
}

fn create_isolated_scan_snapshot(pinned: File, rel_path: &str) -> Result<TempScanSnapshot, String> {
    create_isolated_scan_snapshot_in(&std::env::temp_dir(), pinned, rel_path)
}

fn create_isolated_scan_snapshot_in(
    base: &Path,
    mut pinned: File,
    rel_path: &str,
) -> Result<TempScanSnapshot, String> {
    let meta = pinned
        .metadata()
        .map_err(|e| format!("failed to stat pinned scan target: {e}"))?;
    if meta.len() > MAX_SCAN_SNAPSHOT_BYTES {
        return Err(format!(
            "File size ({} bytes) exceeds isolated scanner snapshot cap ({MAX_SCAN_SNAPSHOT_BYTES} bytes).",
            meta.len()
        ));
    }

    let staging_dir = create_fresh_scan_dir(base)?;
    let safe_ext = clean_normalized_extension(rel_path)
        .filter(|ext| ext.len() <= 10 && ext.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or_else(|| "bin".to_owned());
    let snap_path = staging_dir.join(format!("snapshot.{safe_ext}"));
    // Constructed before the file exists so the per-scan directory is removed on every exit.
    let guard = TempScanSnapshot {
        path: snap_path.clone(),
        dir: staging_dir,
    };

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut dst = opts
        .open(&snap_path)
        .map_err(|e| format!("failed to create isolated scan snapshot: {e}"))?;

    let mut buf = vec![0_u8; READ_CHUNK_BYTES];
    let mut copied: u64 = 0;
    loop {
        let n = pinned
            .read(&mut buf)
            .map_err(|e| format!("failed reading pinned file for scan: {e}"))?;
        if n == 0 {
            break;
        }
        copied = copied.saturating_add(u64::try_from(n).unwrap_or(0));
        if copied > MAX_SCAN_SNAPSHOT_BYTES {
            return Err("File exceeded isolated scanner snapshot cap during read.".to_owned());
        }
        if let Some(slice) = buf.get(..n) {
            dst.write_all(slice)
                .map_err(|e| format!("failed writing isolated scan snapshot: {e}"))?;
        }
    }
    dst.flush()
        .map_err(|e| format!("failed flushing isolated scan snapshot: {e}"))?;
    Ok(guard)
}

/// Copies the handle-pinned confined torrent file into an owner-only temporary snapshot, passes
/// only that isolated snapshot path to the OS antivirus CLI (`-DisableRemediation` on Windows
/// Defender), and deletes the temporary snapshot deterministically afterward.
pub fn scan_confined_file_non_destructive(root: &Path, rel_path: &str) -> LocalScanReport {
    scan_confined_file_with_runner(root, rel_path, &DirectExecRunner)
}

/// Scans a handle-pinned confined torrent file through an explicit [`ExecRunner`] using an
/// owner-only temporary snapshot.
pub fn scan_confined_file_with_runner(
    root: &Path,
    rel_path: &str,
    runner: &dyn ExecRunner,
) -> LocalScanReport {
    let Ok((pinned_file, _)) = bt_disk::path::open_confined_file(root, rel_path, false, false)
    else {
        return LocalScanReport {
            rel_path: rel_path.to_owned(),
            engine: None,
            bucket: ScanVerdictBucket::Error,
            threat_name: None,
            summary: "Refusing to scan missing or non-confined file.".to_owned(),
        };
    };
    let snapshot = match create_isolated_scan_snapshot(pinned_file, rel_path) {
        Ok(snap) => snap,
        Err(err) => {
            return LocalScanReport {
                rel_path: rel_path.to_owned(),
                engine: None,
                bucket: ScanVerdictBucket::Error,
                threat_name: None,
                summary: err,
            };
        }
    };
    let mut report = scan_local_file_with_runner(&snapshot.path, rel_path, runner);
    if report.bucket != ScanVerdictBucket::Unavailable {
        report
            .summary
            .push_str(" (Scanned isolated snapshot; original file untouched.)");
    }
    report
}

#[cfg(test)]
fn drain_scanner_pipe(mut pipe: impl std::io::Read) -> String {
    let mut captured = Vec::new();
    let mut chunk = [0_u8; 4096];
    while let Ok(n) = pipe.read(&mut chunk) {
        if n == 0 {
            break;
        }
        let remaining = MAX_SCANNER_OUTPUT_BYTES.saturating_sub(captured.len());
        if let Some(part) = chunk.get(..n.min(remaining)) {
            captured.extend_from_slice(part);
        }
    }
    String::from_utf8_lossy(&captured).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_magic_byte_mismatch_for_disguised_media() {
        let pe_hdr = b"MZ\x90\x00\x03\x00\x00\x00";
        let warn = check_magic_extension_mismatch("Movie.2026.mkv", pe_hdr);
        assert!(
            warn.as_deref()
                .is_some_and(|w| w.contains("Windows PE Executable (MZ)")),
            "expected PE mismatch warning for .mkv, got {warn:?}"
        );

        assert!(
            check_magic_extension_mismatch("Setup.exe", pe_hdr).is_none(),
            "legitimate .exe with MZ header must not trigger mismatch"
        );

        let pdf_hdr = b"%PDF-1.7\n";
        assert!(check_magic_extension_mismatch("manual.pdf", pdf_hdr).is_none());

        let lnk_mismatch = check_magic_extension_mismatch("Subtitles.srt", &WIN_LNK_HEADER);
        assert!(
            lnk_mismatch
                .as_deref()
                .is_some_and(|w| w.contains("Shell Link"))
        );
        assert!(check_magic_extension_mismatch("poster.jpg", b"PK\x03\x04archive").is_some());
        assert!(check_magic_extension_mismatch("manual.docx", b"PK\x03\x04archive").is_none());
        assert!(
            check_magic_extension_mismatch("photo.png", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")
                .is_some()
        );
        assert!(
            check_magic_extension_mismatch("legacy.doc", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")
                .is_none()
        );
        assert!(
            check_magic_extension_mismatch(
                "readme.txt",
                b"[InternetShortcut]\nURL=https://invalid.example/"
            )
            .is_some()
        );
        assert!(check_magic_extension_mismatch("poster.jpg", b"<!DOCTYPE html><script>").is_some());
    }

    #[test]
    fn inspects_local_file_sha256_and_handles_missing_file() {
        let tmp_dir =
            std::env::temp_dir().join(format!("diskrete_scan_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let file_path = tmp_dir.join("sample.jpg");
        assert!(std::fs::write(&file_path, b"MZfake-pe-inside-jpg").is_ok());

        let rep = inspect_local_file(&file_path, "sample.jpg")
            .unwrap_or_else(|e| panic!("inspect_local_file failed: {e}"));
        assert!(rep.exists);
        assert_eq!(rep.bytes_on_disk, 20);
        assert!(rep.sha256_hex.as_ref().is_some_and(|h| h.len() == 64));
        assert!(rep.magic_mismatch_warning.is_some());

        let missing = inspect_local_file(&tmp_dir.join("nope.bin"), "nope.bin")
            .unwrap_or_else(|e| panic!("missing check failed: {e}"));
        assert!(!missing.exists);
        assert_eq!(missing.sha256_hex, None);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn classifies_pua_crack_versus_high_confidence_malware_and_parses_outputs() {
        assert_eq!(
            classify_scanner_threat("HackTool:Win32/Crack!MTB"),
            ScanVerdictBucket::PuaOrCrack
        );
        assert_eq!(
            classify_scanner_threat("PUA:Win32/Keygen"),
            ScanVerdictBucket::PuaOrCrack
        );
        assert_eq!(
            classify_scanner_threat("TrojanSpy:Win32/RedLineStealer"),
            ScanVerdictBucket::Malware
        );
        assert_eq!(
            classify_scanner_threat("Ransom:Win32/LockBit"),
            ScanVerdictBucket::Malware
        );
        assert_eq!(
            classify_scanner_threat("Trojan:Win32/CrackPatch.UPX"),
            ScanVerdictBucket::Malware
        );
        assert_eq!(
            classify_scanner_threat("Backdoor:Win32/ToolDropper"),
            ScanVerdictBucket::Malware
        );
        assert_eq!(
            classify_scanner_threat("Win32/Patchwork"),
            ScanVerdictBucket::Malware
        );

        let def_out = "Scanning C:\\tmp\\setup.exe...\nThreat Name : HackTool:Win32/Patcher!MSR\n";
        assert_eq!(
            parse_defender_threat(def_out).as_deref(),
            Some("HackTool:Win32/Patcher!MSR")
        );

        let clam_out = "/tmp/setup.exe: Win.Trojan.Generic-1234 FOUND\n";
        assert_eq!(
            parse_clamav_threat(clam_out).as_deref(),
            Some("Win.Trojan.Generic-1234")
        );
    }

    #[test]
    fn confined_inspection_rejects_traversal_and_reads_only_regular_files() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("scanner-confined-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&root);
        let sample = root.join("preview.mkv");
        let bytes: Vec<u8> = (0..8193_u32)
            .map(|i| (i.wrapping_mul(73).wrapping_add(19) % 251) as u8)
            .collect();
        assert!(std::fs::write(&sample, &bytes).is_ok());
        let report = inspect_confined_file(&root, "preview.mkv")
            .unwrap_or_else(|e| panic!("confined inspect failed: {e}"));
        assert_eq!(report.bytes_on_disk, bytes.len() as u64);
        assert!(report.sha256_hex.is_some());
        assert!(inspect_confined_file(&root, "../outside").is_err());
        assert!(inspect_confined_file(&root, "preview.mkv:stream").is_err());
        assert!(inspect_confined_file(&root, r"C:\secret").is_err());
        assert_eq!(
            scan_confined_file_non_destructive(&root, "../outside").bucket,
            ScanVerdictBucket::Error
        );

        #[cfg(unix)]
        {
            let nested = root.join("nested");
            assert!(std::os::unix::fs::symlink(&root, &nested).is_ok());
            assert!(inspect_confined_file(&root, "nested/preview.mkv").is_err());
            assert_eq!(
                scan_confined_file_non_destructive(&root, "nested/preview.mkv").bucket,
                ScanVerdictBucket::Error
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scanner_pipe_is_drained_while_capture_stays_bounded() {
        let bytes: Vec<u8> = (0..(MAX_SCANNER_OUTPUT_BYTES * 3))
            .map(|i| b'A' + (i.wrapping_mul(71).wrapping_add(23) % 26) as u8)
            .collect();
        let captured = drain_scanner_pipe(std::io::Cursor::new(&bytes));
        assert_eq!(captured.len(), MAX_SCANNER_OUTPUT_BYTES);
        let expected_digest = Sha256::digest(bytes.get(..MAX_SCANNER_OUTPUT_BYTES).unwrap_or(&[]));
        let actual_digest = Sha256::digest(captured.as_bytes());
        assert_eq!(actual_digest, expected_digest);
    }

    #[test]
    fn offensive_tool_deny_list_and_extended_magic_mismatches_hold() {
        for label in [
            "HackTool:Win32/Mimikatz",
            "HackTool:Win64/CobaltStrike",
            "PUA:Win32/CoinMiner",
        ] {
            assert_eq!(classify_scanner_threat(label), ScanVerdictBucket::Malware);
        }

        assert!(check_magic_extension_mismatch("movie.ts", b"MZ\x90\x00").is_some());
        assert!(check_magic_extension_mismatch("movie.m4v", b"MZ\x90\x00").is_some());
        assert!(check_magic_extension_mismatch("movie.mkv.", b"MZ\x90\x00").is_some());
        assert!(check_magic_extension_mismatch("movie.mkv ", b"MZ\x90\x00").is_some());
        assert!(check_magic_extension_mismatch("movie.mkv", b"MSCF\x00\x00\x00\x00").is_some());
        assert!(check_magic_extension_mismatch("subs.srt", b"@echo off\r\ncalc").is_some());
    }

    #[test]
    fn tier1_static_checks_flag_lnk_url_vba_and_zip_bomb() {
        let mut lnk_bytes = WIN_LNK_HEADER.to_vec();
        lnk_bytes.extend_from_slice(b"C:\\Windows\\System32\\powershell.exe -enc AAAA");
        let lnk_warn = inspect_static_threats("Launch.lnk", &lnk_bytes, lnk_bytes.len() as u64);
        assert!(
            lnk_warn.iter().any(|w| w.contains("powershell")),
            "expected powershell warning, got {lnk_warn:?}"
        );

        let scf = b"[Shell]\r\nCommand=2\r\nIconFile=\\\\198.51.100.9\\share\\i.ico\r\n";
        let scf_warn = inspect_static_threats("Open.scf", scf, scf.len() as u64);
        assert!(
            scf_warn.iter().any(|w| w.contains("remote IconFile")),
            "expected remote IconFile warning, got {scf_warn:?}"
        );

        let mut ole = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        ole.extend_from_slice(b"\x00\x00_VBA_PROJECT\x00AutoOpen");
        let ole_warn = inspect_static_threats("invoice.doc", &ole, ole.len() as u64);
        assert!(
            ole_warn.iter().any(|w| w.contains("VBA macro")),
            "expected VBA warning, got {ole_warn:?}"
        );

        let mut zip = Vec::with_capacity(38);
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&[0_u8; 14]);
        zip.extend_from_slice(&1024_u32.to_le_bytes());
        zip.extend_from_slice(&(200_u32 * 1024 * 1024).to_le_bytes());
        zip.extend_from_slice(&[0_u8; 12]);
        let zip_warn = inspect_static_threats("bundle.zip", &zip, zip.len() as u64);
        assert!(
            zip_warn.iter().any(|w| w.contains("decompression bomb")),
            "expected ZIP bomb warning, got {zip_warn:?}"
        );
    }

    #[test]
    fn motw_targets_executables_only_and_writes_confined_ads_on_windows() {
        assert!(is_motw_risky_extension("Setup.exe"));
        assert!(is_motw_risky_extension("run.bat "));
        assert!(is_motw_risky_extension("disc.iso"));
        // Active web content and scriptable documents are included in the fallback list too.
        assert!(is_motw_risky_extension("readme.html"));
        assert!(is_motw_risky_extension("INDEX.HTM"));
        assert!(is_motw_risky_extension("art/cover.svg"));
        assert!(is_motw_risky_extension("Manual.PDF"));
        assert!(!is_motw_risky_extension("Movie.mkv"));
        assert!(!is_motw_risky_extension("Subs.srt"));

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("scanner-motw-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&root);
        assert!(std::fs::write(root.join("Setup.exe"), b"MZtest").is_ok());
        assert!(std::fs::write(root.join("Movie.mkv"), b"video").is_ok());
        assert!(std::fs::write(root.join("notes.txt"), b"hello").is_ok());

        assert!(apply_mark_of_the_web_confined(&root, "../escape.exe").is_err());

        #[cfg(windows)]
        {
            for rel in ["Setup.exe", "Movie.mkv", "notes.txt"] {
                if apply_mark_of_the_web_confined(&root, rel) == Ok(true) {
                    let ads = std::fs::read_to_string(format!(
                        "{}:Zone.Identifier",
                        root.join(rel).display()
                    ))
                    .unwrap_or_default();
                    assert_eq!(ads, "[ZoneTransfer]\r\nZoneId=3\r\n");
                    assert!(!ads.contains("HostUrl"));
                    assert!(!ads.contains("ReferrerUrl"));
                }
            }
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            assert_eq!(
                apply_mark_of_the_web_confined(&root, "Movie.mkv"),
                Ok(false)
            );
            assert_eq!(
                apply_mark_of_the_web_confined(&root, "notes.txt"),
                Ok(false)
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn isolated_scan_snapshot_copies_pinned_bytes_and_cleans_up_on_drop() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("scanner-iso-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&root);
        let payload = b"MZ\x90\x00snapshot-payload";
        assert!(std::fs::write(root.join("Setup.exe"), payload).is_ok());

        let (pinned, _) = bt_disk::path::open_confined_file(&root, "Setup.exe", false, false)
            .unwrap_or_else(|e| panic!("open_confined_file failed: {e}"));
        let snap = create_isolated_scan_snapshot(pinned, "Setup.exe")
            .unwrap_or_else(|e| panic!("snapshot creation failed: {e}"));
        let snap_path = snap.path.clone();
        assert!(snap_path.is_file());
        assert_eq!(std::fs::read(&snap_path).unwrap_or_default(), payload);

        drop(snap);
        assert!(
            !snap_path.exists(),
            "isolated scan snapshot must be removed deterministically on drop"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn inspect_confined_file_bounded_skips_sha256_above_byte_cap() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("scanner-bounded-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&root);
        let mut payload = vec![0x41_u8; 64 * 1024];
        if let Some(hdr) = payload.get_mut(..4) {
            hdr.copy_from_slice(b"MZ\x90\x00");
        }
        assert!(std::fs::write(root.join("big.bin"), &payload).is_ok());

        // Within cap: hashes completely.
        let ok_rep = inspect_confined_file_bounded(
            &root,
            "big.bin",
            128 * 1024,
            std::time::Duration::from_secs(5),
        )
        .unwrap_or_else(|e| panic!("bounded inspect within cap failed: {e}"));
        assert!(ok_rep.exists);
        assert_eq!(ok_rep.bytes_on_disk, 65_536);
        assert!(ok_rep.sha256_hex.is_some());

        // Exceeding cap: still reads magic header & warns, but skips SHA-256 without blocking.
        let capped_rep = inspect_confined_file_bounded(
            &root,
            "big.bin",
            16 * 1024,
            std::time::Duration::from_secs(5),
        )
        .unwrap_or_else(|e| panic!("bounded inspect over cap failed: {e}"));
        assert!(capped_rep.exists);
        assert_eq!(capped_rep.bytes_on_disk, 65_536);
        assert!(capped_rep.sha256_hex.is_none());
        assert_eq!(
            capped_rep.magic_kind.as_deref(),
            Some("Windows PE Executable (MZ)")
        );
        assert!(
            capped_rep
                .static_warnings
                .iter()
                .any(|w| w.contains("exceeds inspection cap")),
            "expected inspection cap warning, got {:?}",
            capped_rep.static_warnings
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn filename_safety_classifier_flags_spoofs_and_respects_media_bytes() {
        // BiDi override and double extensions are always high-risk and unchecked by default.
        let bidi = inspect_filename_safety("Readme\u{202E}fdp.exe");
        assert!(bidi.is_flagged);
        assert!(bidi.has_bidi_override);
        assert!(!bidi.default_selected);
        assert!(bidi.safe_display_name.contains("[U+202E:RLO]"));

        let dbl = inspect_filename_safety("Movie.2026.1080p.mkv.exe ");
        assert!(dbl.is_flagged);
        assert!(dbl.has_double_extension_spoof);
        assert_eq!(dbl.matched_extension.as_deref(), Some(".exe"));
        assert!(!dbl.default_selected);

        // Code-running formats are flagged while clean dotted titles are untouched.
        for risky in [
            "Manual.chm",
            "Player.msix",
            "Invoice.docm",
            "Tool.AppImage",
            "Subs.mkv.lnk.",
        ] {
            let v = inspect_filename_safety(risky);
            assert!(v.is_flagged, "{risky} should be flagged");
            assert!(!v.default_selected);
        }
        for safe in [
            "Chicken.Run",
            "Mission.Command",
            "Remote.Desktop",
            "Movie.2026.mkv",
            "Notes.docx",
        ] {
            let v = inspect_filename_safety(safe);
            assert!(!v.is_flagged, "{safe} should stay clean");
            assert!(v.default_selected);
        }

        // Cheap decoy executables next to a large video stay classified as media + high_risk.
        let (profile, verdicts) = classify_torrent_files(&[
            ("Movie.2026.mkv", 2 * 1024 * 1024 * 1024),
            ("Play.exe", 5 * 1024 * 1024),
            ("codec.dll", 1024 * 1024),
            ("subs/English.srt", 32_768),
        ]);
        assert_eq!(profile, TorrentSafetyProfile::Media);
        assert_eq!(verdicts.len(), 4);
        assert_eq!(
            verdicts.first().map(|v| (v.risk_level, v.default_selected)),
            Some((FilenameRiskLevel::Safe, true))
        );
        assert_eq!(
            verdicts.get(1).map(|v| (v.risk_level, v.default_selected)),
            Some((FilenameRiskLevel::HighRisk, false))
        );
        assert_eq!(
            verdicts.get(2).map(|v| (v.risk_level, v.default_selected)),
            Some((FilenameRiskLevel::HighRisk, false))
        );
        assert_eq!(
            verdicts.get(3).map(|v| (v.risk_level, v.default_selected)),
            Some((FilenameRiskLevel::Safe, true))
        );

        // Genuine software repack with setup installer + bins keeps Setup.exe as routine_software
        // (still unchecked by default unless the user explicitly checks it), while scripts remain high_risk.
        let (sw_profile, sw_verdicts) = classify_torrent_files(&[
            ("Setup.exe", 50 * 1024 * 1024),
            ("data-1.bin", 10 * 1024 * 1024 * 1024),
            ("data-2.bin", 10 * 1024 * 1024 * 1024),
            ("post_install.ps1", 1024),
        ]);
        assert_eq!(sw_profile, TorrentSafetyProfile::Software);
        assert_eq!(
            sw_verdicts
                .first()
                .map(|v| (v.risk_level, v.default_selected)),
            Some((FilenameRiskLevel::RoutineSoftware, false))
        );
        assert_eq!(
            sw_verdicts
                .get(3)
                .map(|v| (v.risk_level, v.default_selected)),
            Some((FilenameRiskLevel::HighRisk, false))
        );
    }

    #[test]
    fn contains_unc_path_scans_past_leading_non_unc_backslashes() {
        assert!(!contains_unc_path("plain \\\\ text"));
        assert!(contains_unc_path(
            "prefix \\\\ spaced then \\\\fileserver.local\\share"
        ));
        assert!(contains_unc_path("\\\\192.168.1.10\\public"));

        // .lnk carrying `\\ ` followed later by `\\server\share` triggers warning, while clean
        // binary sample skips UTF-8 allocation and produces zero warnings.
        let mut lnk_sample = WIN_LNK_HEADER.to_vec();
        lnk_sample.extend_from_slice(b"note \\\\ here and \\\\corp-fs\\drop\\x");
        let w = inspect_static_threats("shortcut.lnk", &lnk_sample, lnk_sample.len() as u64);
        assert!(w.iter().any(|m| m.contains("UNC")));
        assert!(inspect_static_threats("movie.mkv", &[0x1A, 0x45, 0xDF, 0xA3], 4).is_empty());
    }
}
