//! Cross-platform path & symlink sanitizer and collision resolver.

use std::collections::{HashMap, HashSet};

use unicode_normalization::UnicodeNormalization;

use crate::MetainfoError;

/// Maximum permitted path / symlink depth in components (libtorrent parity: 100 accepted, 101 rejected).
pub const MAX_PATH_DEPTH: usize = 100;

/// Maximum UTF-8 byte length of a single sanitized path component.
pub const MAX_COMPONENT_BYTES: usize = 255;

/// Safety cap on collision disambiguation retries per torrent to prevent O(N^2) collision DoS.
const MAX_TOTAL_COLLISION_PROBES: usize = 250_000;

const WINDOWS_RESERVED_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Returns `true` if `ch` is a Unicode BiDi formatting control, isolate, or BOM
/// that must be stripped to prevent Trojan-Source / extension-spoofing attacks.
#[must_use]
pub const fn is_forbidden_bidi_or_bom(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Returns `true` if `component` (or its stem before the first `.` after trimming trailing spaces)
/// matches any of the 22 Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
#[must_use]
pub fn is_windows_reserved_name(component: &str) -> bool {
    let stem = match component.split_once('.') {
        Some((prefix, _)) => prefix,
        None => component,
    };
    let stem_trimmed = stem.trim_end_matches(' ');
    WINDOWS_RESERVED_NAMES
        .iter()
        .any(|reserved| stem_trimmed.eq_ignore_ascii_case(reserved))
}

/// Decodes raw possibly-non-UTF-8 bytes into a valid UTF-8 string, replacing every invalid
/// byte sequence (including overlong `.`, surrogates, truncated or 5-byte UTF-8) with `'_'`,
/// and stripping ASCII controls (`< 0x20`, `0x7F`) and all BiDi / BOM controls.
#[must_use]
pub fn clean_utf8_and_controls(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for chunk in raw.utf8_chunks() {
        for ch in chunk.valid().chars() {
            let code = ch as u32;
            if code < 0x20 || code == 0x7F || is_forbidden_bidi_or_bom(ch) {
                continue;
            }
            out.push(ch);
        }
        if !chunk.invalid().is_empty() {
            // Replace every byte of an invalid UTF-8 sequence (e.g. overlong `.` `\xc0\xae`)
            // with `_` so it can never coalesce into `.` or `..`.
            for _ in chunk.invalid() {
                out.push('_');
            }
        }
    }
    out
}

/// Sanitizes a single segment (after splitting on `/` and `\`) into a safe filename component,
/// returning `None` if it reduces to nothing (e.g. `.` / `..` / trailing dots/spaces / empty).
#[must_use]
pub fn sanitize_single_segment(segment: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(segment.len());
    for ch in segment.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7F || is_forbidden_bidi_or_bom(ch) {
            continue;
        }
        match ch {
            '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*' => cleaned.push('_'),
            other => cleaned.push(other),
        }
    }

    let trimmed = cleaned.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return None;
    }

    // Also guard pure-dot stems (e.g. `.` or `..` if somehow left).
    if trimmed == "." || trimmed == ".." {
        return None;
    }

    let mut truncated = truncate_component_preserving_ext(trimmed, MAX_COMPONENT_BYTES);
    if truncated.is_empty() {
        return None;
    }

    if is_windows_reserved_name(&truncated) {
        let mut prefixed = String::with_capacity(truncated.len().saturating_add(1));
        prefixed.push('_');
        prefixed.push_str(&truncated);
        truncated = truncate_component_preserving_ext(&prefixed, MAX_COMPONENT_BYTES);
    }

    if truncated.is_empty() {
        None
    } else {
        Some(truncated)
    }
}

/// Splits raw bytes on `/` and `\` (after UTF-8/control/BiDi cleaning) into safe path segments.
#[must_use]
pub fn sanitize_bytes_to_segments(raw: &[u8]) -> Vec<String> {
    let cleaned = clean_utf8_and_controls(raw);
    let mut out = Vec::new();
    for piece in cleaned.split(['/', '\\']) {
        if let Some(seg) = sanitize_single_segment(piece) {
            out.push(seg);
        }
    }
    out
}

/// Sanitizes `info.name` as a single root filename/folder component; if sanitization strips
/// everything (e.g. `..`, `.`, `///`, `\0\0`), falls back to `fallback_hex`.
#[must_use]
pub fn sanitize_torrent_name(raw: &[u8], fallback_hex: &str) -> String {
    let segments = sanitize_bytes_to_segments(raw);
    if segments.is_empty() {
        return truncate_component_preserving_ext(fallback_hex, MAX_COMPONENT_BYTES);
    }
    let joined = segments.join("_");
    sanitize_single_segment(&joined)
        .unwrap_or_else(|| truncate_component_preserving_ext(fallback_hex, MAX_COMPONENT_BYTES))
}

/// Sanitizes a multi-component relative path list (`files[i].path` / `path.utf-8` / `file tree`),
/// enforcing [`MAX_PATH_DEPTH`] (100 components accepted, 101 rejected).
pub fn sanitize_relative_path<'a, I>(raw_components: I) -> Result<Vec<String>, MetainfoError>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut raw_count: usize = 0;
    let mut out = Vec::new();
    for comp in raw_components {
        raw_count = raw_count.saturating_add(1);
        if raw_count > MAX_PATH_DEPTH {
            return Err(MetainfoError::PathDepthExceeded {
                limit: MAX_PATH_DEPTH,
            });
        }
        let segments = sanitize_bytes_to_segments(comp);
        for seg in segments {
            out.push(seg);
            if out.len() > MAX_PATH_DEPTH {
                return Err(MetainfoError::PathDepthExceeded {
                    limit: MAX_PATH_DEPTH,
                });
            }
        }
    }
    if out.is_empty() {
        return Err(MetainfoError::UnsafePath(
            "relative file path sanitized to empty".to_owned(),
        ));
    }
    Ok(out)
}

/// Sanitizes a BEP 47 `symlink path` list, enforcing [`MAX_PATH_DEPTH`] and rejecting
/// empty or root-escaping targets (leading `/`, `\`, Windows drive prefixes, or `..` past root).
pub fn sanitize_symlink_path<'a, I>(raw_components: I) -> Result<Vec<String>, MetainfoError>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut raw_list: Vec<&'a [u8]> = Vec::new();
    for comp in raw_components {
        if raw_list.len() >= MAX_PATH_DEPTH {
            return Err(MetainfoError::PathDepthExceeded {
                limit: MAX_PATH_DEPTH,
            });
        }
        raw_list.push(comp);
    }
    if raw_list.is_empty() {
        return Err(MetainfoError::UnsafePath("empty symlink path".to_owned()));
    }

    if let Some(&first) = raw_list.first() {
        let cleaned_first = clean_utf8_and_controls(first);
        if cleaned_first.starts_with('/') || cleaned_first.starts_with('\\') {
            return Err(MetainfoError::UnsafePath(
                "absolute symlink target forbidden".to_owned(),
            ));
        }
        let mut chars = cleaned_first.chars();
        if let (Some(c0), Some(':')) = (chars.next(), chars.next())
            && c0.is_ascii_alphabetic()
        {
            return Err(MetainfoError::UnsafePath(
                "drive-prefixed symlink target forbidden".to_owned(),
            ));
        }
    }

    let mut resolved: Vec<String> = Vec::new();
    for &comp in &raw_list {
        let cleaned = clean_utf8_and_controls(comp);
        for part in cleaned.split(['/', '\\']) {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                if resolved.pop().is_none() {
                    return Err(MetainfoError::UnsafePath(
                        "symlink target escapes torrent root via '..'".to_owned(),
                    ));
                }
            } else if let Some(seg) = sanitize_single_segment(part) {
                resolved.push(seg);
                if resolved.len() > MAX_PATH_DEPTH {
                    return Err(MetainfoError::PathDepthExceeded {
                        limit: MAX_PATH_DEPTH,
                    });
                }
            }
        }
    }

    if resolved.is_empty() {
        return Err(MetainfoError::UnsafePath(
            "symlink path sanitized to empty".to_owned(),
        ));
    }
    Ok(resolved)
}

/// Splits `s` into `(stem, ext)` preserving compound `.tar.*` extensions and single `.ext`.
fn split_extension(s: &str) -> Option<(&str, &str)> {
    for compound in ["tar.gz", "tar.bz2", "tar.xz", "tar.zst"] {
        let dot_compound = format!(".{compound}");
        if let Some(stem) = s.strip_suffix(&dot_compound)
            && !stem.is_empty()
        {
            return Some((stem, compound));
        }
    }
    let (stem, ext) = s.rsplit_once('.')?;
    if !stem.is_empty() && !ext.is_empty() && ext.len() <= 64 {
        Some((stem, ext))
    } else {
        None
    }
}

/// Truncates `s` so its UTF-8 byte length is `<= max_bytes` without splitting multi-byte
/// UTF-8 codepoints, preserving reasonable file extensions (`1..=64` bytes) where possible.
#[must_use]
pub fn truncate_component_preserving_ext(s: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    if s.len() <= max_bytes {
        return s.to_owned();
    }

    if let Some((stem, ext)) = split_extension(s) {
        let suffix_len = ext.len().saturating_add(1);
        if max_bytes > suffix_len.saturating_add(3) {
            let stem_budget = max_bytes.saturating_sub(suffix_len);
            let stem_cut = floor_char_boundary(stem, stem_budget);
            let stem_prefix = stem.get(..stem_cut).unwrap_or("");
            let stem_trimmed = stem_prefix.trim_end_matches(['.', ' ']);
            let stem_final = if stem_trimmed.is_empty() {
                "_"
            } else {
                stem_trimmed
            };
            let mut out = String::with_capacity(stem_final.len().saturating_add(suffix_len));
            out.push_str(stem_final);
            out.push('.');
            out.push_str(ext);
            if out.len() <= max_bytes {
                return out;
            }
        }
    }

    let cut = floor_char_boundary(s, max_bytes);
    let prefix = s.get(..cut).unwrap_or("");
    let trimmed = prefix.trim_end_matches(['.', ' ']);
    trimmed.to_owned()
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx = idx.saturating_sub(1);
    }
    idx
}

/// Computes the canonical case-insensitive + NFC-normalized collision key for a path component.
#[must_use]
pub fn collision_component_key(component: &str) -> String {
    let nfc_first: String = component.nfc().collect();
    let lowered: String = nfc_first.to_lowercase();
    lowered.nfc().collect()
}

/// Input descriptor for the collision resolver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollisionCandidate {
    pub path: Vec<String>,
    pub length: u64,
    pub is_pad: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotKind {
    Normal,
    Pad(u64),
}

/// Resolves case-insensitive, NFC/NFD, file-vs-directory (directories always win regardless of
/// order), and BEP 47 pad-file collisions deterministically in O(N) amortized time.
pub fn resolve_file_collisions(candidates: &mut [CollisionCandidate]) -> Result<(), MetainfoError> {
    let mut dir_keys: HashSet<Vec<String>> = HashSet::new();

    // Pass 1: register EVERY directory prefix of EVERY file (directories always win).
    for cand in candidates.iter() {
        let len = cand.path.len();
        if len <= 1 {
            continue;
        }
        let mut prefix = Vec::with_capacity(len.saturating_sub(1));
        for comp in cand.path.iter().take(len.saturating_sub(1)) {
            prefix.push(collision_component_key(comp));
            dir_keys.insert(prefix.clone());
        }
    }

    let mut used_slots: HashMap<Vec<String>, SlotKind> = HashMap::with_capacity(candidates.len());
    let mut next_counters: HashMap<Vec<String>, u64> = HashMap::new();
    let mut total_probes: usize = 0;

    // Pass 2: assign final disambiguated paths.
    for cand in candidates.iter_mut() {
        let base_keys: Vec<String> = cand
            .path
            .iter()
            .map(|c| collision_component_key(c))
            .collect();

        let collides = |keys: &[String], is_pad: bool, len: u64| -> bool {
            if dir_keys.contains(keys) {
                return true;
            }
            match used_slots.get(keys) {
                None => false,
                Some(SlotKind::Pad(existing_len)) if is_pad && *existing_len == len => false,
                Some(_) => true,
            }
        };

        if !collides(&base_keys, cand.is_pad, cand.length) {
            let slot = if cand.is_pad {
                SlotKind::Pad(cand.length)
            } else {
                SlotKind::Normal
            };
            used_slots.insert(base_keys, slot);
            continue;
        }

        let mut counter = next_counters.get(&base_keys).copied().unwrap_or(1);
        let original_last = cand.path.last().cloned().unwrap_or_default();

        loop {
            total_probes = total_probes.saturating_add(1);
            if total_probes > MAX_TOTAL_COLLISION_PROBES {
                return Err(MetainfoError::UnsafePath(
                    "excessive path collision count".to_owned(),
                ));
            }

            let renamed_last = disambiguate_filename(&original_last, counter);
            let mut trial_keys = base_keys.clone();
            if let Some(last_key) = trial_keys.last_mut() {
                *last_key = collision_component_key(&renamed_last);
            }

            if !collides(&trial_keys, cand.is_pad, cand.length) {
                if let Some(last_name) = cand.path.last_mut() {
                    *last_name = renamed_last;
                }
                let slot = if cand.is_pad {
                    SlotKind::Pad(cand.length)
                } else {
                    SlotKind::Normal
                };
                used_slots.insert(trial_keys, slot);
                next_counters.insert(base_keys, counter.saturating_add(1));
                break;
            }

            counter = counter.saturating_add(1);
        }
    }

    Ok(())
}

fn disambiguate_filename(original: &str, counter: u64) -> String {
    let suffix = format!(".{counter}");
    if let Some((stem, ext)) = split_extension(original) {
        let tail_len = suffix.len().saturating_add(1).saturating_add(ext.len());
        if MAX_COMPONENT_BYTES > tail_len {
            let stem_budget = MAX_COMPONENT_BYTES.saturating_sub(tail_len);
            let stem_cut = floor_char_boundary(stem, stem_budget);
            let stem_prefix = stem.get(..stem_cut).unwrap_or("");
            let stem_trimmed = stem_prefix.trim_end_matches(['.', ' ']);
            let stem_final = if stem_trimmed.is_empty() {
                "_"
            } else {
                stem_trimmed
            };
            let candidate = format!("{stem_final}{suffix}.{ext}");
            if !is_windows_reserved_name(&candidate) && candidate.len() <= MAX_COMPONENT_BYTES {
                return candidate;
            }
        }
    }

    let base_budget = MAX_COMPONENT_BYTES.saturating_sub(suffix.len());
    let base_cut = floor_char_boundary(original, base_budget);
    let base_prefix = original.get(..base_cut).unwrap_or("");
    let base_trimmed = base_prefix.trim_end_matches(['.', ' ']);
    let base_final = if base_trimmed.is_empty() {
        "_"
    } else {
        base_trimmed
    };
    let mut candidate = format!("{base_final}{suffix}");
    if is_windows_reserved_name(&candidate) {
        candidate = format!("_{candidate}");
    }
    truncate_component_preserving_ext(&candidate, MAX_COMPONENT_BYTES)
}
