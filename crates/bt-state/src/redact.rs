//! Structured log, URL, HTTP header, and environment-variable redaction (`bt-state`).
//!
//! Ensures tracker passkeys, URL userinfo passwords, bearer tokens, cookies,
//! proxy passwords, and API secrets never leak into logs or diagnostic exports.

use std::fmt;

use zeroize::Zeroizing;

/// Zeroize-on-drop wrapper for in-memory secret values whose `Debug` and
/// `Display` implementations unconditionally emit `"[REDACTED]"`.
#[derive(Clone)]
pub struct RedactedSecret {
    inner: Zeroizing<Vec<u8>>,
}

impl RedactedSecret {
    /// Wraps raw secret bytes in a zeroize-on-drop redacted container.
    #[must_use]
    pub fn new(secret: impl Into<Vec<u8>>) -> Self {
        Self {
            inner: Zeroizing::new(secret.into()),
        }
    }

    /// Wraps a UTF-8 secret string in a zeroize-on-drop redacted container.
    #[must_use]
    pub fn from_str_secret(secret: &str) -> Self {
        Self::new(secret.as_bytes().to_vec())
    }

    /// Explicitly borrows the underlying secret bytes for cryptographic or network use.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.inner
    }

    /// Explicitly borrows the underlying secret as UTF-8 if valid.
    #[must_use]
    pub fn expose_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.inner).ok()
    }

    /// Returns `true` if the secret buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for RedactedSecret {
    fn eq(&self, other: &Self) -> bool {
        if self.inner.len() != other.inner.len() {
            return false;
        }
        let mut diff = 0_u8;
        for (&a, &b) in self.inner.iter().zip(other.inner.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl Eq for RedactedSecret {}

const REDACTED_MARKER: &str = "[REDACTED]";

const URL_SCHEMES: [&str; 10] = [
    "https://",
    "http://",
    "udp://",
    "socks5h://",
    "socks5://",
    "socks4a://",
    "socks4://",
    "wss://",
    "ws://",
    "ftp://",
];

const SENSITIVE_QUERY_KEYS: [&str; 37] = [
    // Private-tracker credential parameter spellings beyond `passkey` (xbtit `pid`, `uk`,
    // per-user announce `key`, RSS keys).
    "pid",
    "uk",
    "key",
    "rsskey",
    "user_key",
    "torrent_key",
    "passhash",
    "passkey",
    "torrent_pass",
    "authkey",
    "secret",
    "auth",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "auth_token",
    "bearer",
    "password",
    "passwd",
    "pass",
    "pwd",
    "cookie",
    "cookie_value",
    "bt_session",
    "session",
    "session_id",
    "sid",
    "private_key",
    "client_secret",
    "hmac",
    "signature",
    "sig",
    "info_hash",
    "info_hash2",
];

const SENSITIVE_EXACT_KEYS: [&str; 45] = [
    "COOKIE",
    "COOKIE_VALUE",
    "BT_SESSION",
    "PROXY_PASS",
    "PROXY_PASSWORD",
    "HTTP_PROXY_PASS",
    "SOCKS_PASS",
    "SOCKS5_PASSWORD",
    "BT_API_TOKEN",
    "BT_API_KEY",
    "BT_PASSKEY",
    "BT_SECRET",
    "BT_VAULT_KEY",
    "SMTP_PASS",
    "SMTP_PASSWORD",
    "API_TOKEN",
    "API_KEY",
    "API_SECRET",
    "AUTH_TOKEN",
    "ACCESS_TOKEN",
    "REFRESH_TOKEN",
    "ID_TOKEN",
    "BEARER_TOKEN",
    "SECRET_KEY",
    "PRIVATE_KEY",
    "VAULT_KEY",
    "VAULT_PASSPHRASE",
    "DB_PASSWORD",
    "PASSKEY",
    "TORRENT_PASS",
    "AUTHKEY",
    "AUTH_KEY",
    "PASSWORD",
    "PASSWD",
    "PWD",
    "SECRET",
    "AUTH",
    "TOKEN",
    "CLIENT_SECRET",
    "WEBHOOK_SECRET",
    "AUTHORIZATION",
    "PROXY_AUTHORIZATION",
    "SET_COOKIE",
    "X_CSRF_TOKEN",
    "X_SESSION_ID",
];

const SENSITIVE_KEY_SUFFIXES: [&str; 14] = [
    "_PASS",
    "_PASSWORD",
    "_PASSWD",
    "_TOKEN",
    "_SECRET",
    "_API_KEY",
    "_APIKEY",
    "_PASSKEY",
    "_AUTH_KEY",
    "_PRIVATE_KEY",
    "_ACCESS_KEY",
    "_SECRET_KEY",
    "_VAULT_KEY",
    "_PASSPHRASE",
];

/// Redacts credentials, passkeys, and secret query/path parameters from a URL string.
///
/// Scrubs:
/// - `scheme://user:password@host` -> `scheme://user:[REDACTED]@host` (and `scheme://token@host` -> `scheme://[REDACTED]@host`)
/// - sensitive query/fragment parameters (`?passkey=`, `&secret=`, `?auth=`, `&token=`, `&api_key=`, `&password=`, etc.)
/// - private-tracker path-embedded passkeys (`/announce/<token>`, `/<24+alnum>/announce`, `/passkey/<val>`)
#[must_use]
pub fn redact_url(url: &str) -> String {
    let Some(scheme_len) = match_url_scheme_len(url) else {
        if let Some((path_part, qf_part)) = split_pair_url_path_tail(url) {
            return format!(
                "{path_part}{}",
                redact_query_and_fragment_with_pair(qf_part, true)
            );
        }
        return redact_query_and_fragment_only(url);
    };

    let scheme = url.get(..scheme_len).unwrap_or("");
    let after_scheme = url.get(scheme_len..).unwrap_or("");

    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = after_scheme.get(..auth_end).unwrap_or("");
    let tail = after_scheme.get(auth_end..).unwrap_or("");

    let mut out = String::with_capacity(url.len().saturating_add(16));
    out.push_str(scheme);

    if let Some((userinfo, host)) = authority.rsplit_once('@') {
        if let Some((user, _pass)) = userinfo.split_once(':') {
            out.push_str(user);
            out.push(':');
            out.push_str(REDACTED_MARKER);
        } else {
            out.push_str(REDACTED_MARKER);
        }
        out.push('@');
        out.push_str(host);
    } else {
        out.push_str(authority);
    }

    if !tail.is_empty() {
        let (path_part, qf_part) = match tail.find(['?', '#']) {
            Some(idx) => (tail.get(..idx).unwrap_or(""), tail.get(idx..).unwrap_or("")),
            None => (tail, ""),
        };

        let is_pair_path = path_part
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .is_some_and(|seg| seg.eq_ignore_ascii_case("pair"));
        if !path_part.is_empty() {
            redact_url_path_into(path_part, &mut out);
        }
        if !qf_part.is_empty() {
            out.push_str(&redact_query_and_fragment_with_pair(qf_part, is_pair_path));
        }
    }

    out
}

/// Scrubs sensitive credentials, tokens, headers, URLs, and secret environment
/// variables from arbitrary log lines or diagnostic text in linear time.
#[must_use]
pub fn redact_sensitive(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0_usize;

    while i < input.len() {
        let Some(rest) = input.get(i..) else {
            break;
        };

        if is_url_start_boundary(input, i)
            && rest
                .get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("magnet:?"))
        {
            out.push_str("[REDACTED_MAGNET]");
            i = i.saturating_add(find_url_token_end(rest));
            continue;
        }

        // 1. Embedded URLs (tracker URLs, proxy URLs, webhooks).
        if is_url_start_boundary(input, i)
            && let Some(_scheme_len) = match_url_scheme_len(rest)
        {
            let url_end = find_url_token_end(rest);
            if let Some(url_slice) = rest.get(..url_end) {
                out.push_str(&redact_url(url_slice));
                i = i.saturating_add(url_end);
                continue;
            }
        }

        // 1b. Bare `/pair?fp=...#<code>` or `/pair#<code>` relative paths in HTTP/diagnostic logs.
        if is_url_start_boundary(input, i)
            && let Some(consumed) = match_relative_pair_url_len(rest)
            && let Some(pair_slice) = rest.get(..consumed)
        {
            out.push_str(&redact_url(pair_slice));
            i = i.saturating_add(consumed);
            continue;
        }

        // 2. HTTP / diagnostic headers (`Authorization:`, `Proxy-Authorization:`, `Cookie:`, `Set-Cookie:`, etc.).
        if is_key_boundary(input, i)
            && let Some((consumed, replacement)) = try_redact_header(rest)
        {
            out.push_str(&replacement);
            i = i.saturating_add(consumed);
            continue;
        }

        // 3. Inline `Bearer <token>` outside explicit headers.
        if is_key_boundary(input, i)
            && let Some((consumed, replacement)) = try_redact_inline_bearer(rest)
        {
            out.push_str(&replacement);
            i = i.saturating_add(consumed);
            continue;
        }

        // 4. Secret environment variables, key=value, key: value, and JSON `"key": "value"`.
        if is_key_boundary(input, i)
            && let Some((consumed, replacement)) = try_redact_key_value(rest)
        {
            out.push_str(&replacement);
            i = i.saturating_add(consumed);
            continue;
        }

        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    out
}

fn match_url_scheme_len(s: &str) -> Option<usize> {
    for scheme in URL_SCHEMES {
        if let Some(prefix) = s.get(..scheme.len())
            && prefix.eq_ignore_ascii_case(scheme)
        {
            return Some(scheme.len());
        }
    }
    None
}

fn is_url_start_boundary(full: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let Some(prev) = full.get(..idx).and_then(|s| s.chars().next_back()) else {
        return true;
    };
    !prev.is_ascii_alphanumeric()
}

fn is_key_boundary(full: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let Some(prev) = full.get(..idx).and_then(|s| s.chars().next_back()) else {
        return true;
    };
    !(prev.is_ascii_alphanumeric() || prev == '_' || prev == '-')
}

fn find_url_token_end(rest: &str) -> usize {
    let mut end = 0_usize;
    let mut bracket_depth = 0_usize;
    for ch in rest.chars() {
        if ch == '[' {
            bracket_depth = bracket_depth.saturating_add(1);
            end = end.saturating_add(ch.len_utf8());
            continue;
        }
        if ch == ']' && bracket_depth > 0 {
            bracket_depth = bracket_depth.saturating_sub(1);
            end = end.saturating_add(ch.len_utf8());
            continue;
        }
        if ch.is_ascii_whitespace() || matches!(ch, '"' | '\'' | '`' | '<' | '>' | ')' | ']' | '}')
        {
            break;
        }
        end = end.saturating_add(ch.len_utf8());
    }
    // Strip trailing sentence/list punctuation or Rust/JSON escape backslash before a quote.
    while end > 0 {
        if let Some(last) = rest.get(..end).and_then(|s| s.chars().next_back())
            && matches!(last, ',' | ';' | '\\')
        {
            end = end.saturating_sub(last.len_utf8());
        } else {
            break;
        }
    }
    end
}

fn redact_url_path_into(path_part: &str, out: &mut String) {
    let segs: Vec<&str> = path_part.split('/').collect();
    for idx in 0..segs.len() {
        if idx > 0 {
            out.push('/');
        }
        let seg = segs.get(idx).copied().unwrap_or("");
        let prev = idx.checked_sub(1).and_then(|p| segs.get(p).copied());
        let next = segs.get(idx.saturating_add(1)).copied();

        let redact_by_prev_announce = prev.is_some_and(is_announce_endpoint_segment)
            && seg.len() >= 16
            && is_passkey_token(seg);
        let redact_by_prev_key = prev.is_some_and(|p| {
            p.eq_ignore_ascii_case("passkey")
                || p.eq_ignore_ascii_case("secret")
                || p.eq_ignore_ascii_case("auth")
                || p.eq_ignore_ascii_case("token")
        }) && !seg.is_empty();
        let redact_by_next_announce = next.is_some_and(is_announce_endpoint_segment)
            && is_passkey_token(seg)
            && (seg.len() >= 24 || (seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit())));

        if redact_by_prev_announce || redact_by_prev_key || redact_by_next_announce {
            out.push_str(REDACTED_MARKER);
        } else {
            out.push_str(seg);
        }
    }
}

/// Matches `announce` / `scrape` endpoint path segments, including script-suffixed spellings
/// such as `announce.php` that follow a path-embedded passkey.
fn is_announce_endpoint_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    ["announce", "scrape"].iter().any(|base| {
        lower == *base
            || lower
                .strip_prefix(base)
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

fn is_passkey_token(seg: &str) -> bool {
    !seg.is_empty()
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn match_relative_pair_url_len(rest: &str) -> Option<usize> {
    if !rest.starts_with('/') {
        return None;
    }
    let tok_end = find_url_token_end(rest);
    let token = rest.get(..tok_end)?;
    split_pair_url_path_tail(token)?;
    Some(tok_end)
}

fn split_pair_url_path_tail(url: &str) -> Option<(&str, &str)> {
    let qf_idx = url.find(['?', '#'])?;
    let path_part = url.get(..qf_idx)?;
    let is_pair = path_part
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .is_some_and(|seg| seg.eq_ignore_ascii_case("pair"));
    if is_pair {
        Some((path_part, url.get(qf_idx..).unwrap_or("")))
    } else {
        None
    }
}

fn redact_query_and_fragment_only(input: &str) -> String {
    redact_query_and_fragment_with_pair(input, false)
}

fn redact_query_and_fragment_with_pair(input: &str, redact_pair_fragment: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0_usize;
    let mut in_fragment = false;

    while pos < input.len() {
        let Some(rest) = input.get(pos..) else {
            break;
        };
        if let Some(delim) = rest.chars().next()
            && matches!(delim, '?' | '#' | '&')
        {
            if delim == '#' {
                in_fragment = true;
            }
            out.push(delim);
            pos = pos.saturating_add(delim.len_utf8());
            if in_fragment
                && redact_pair_fragment
                && !rest.get(delim.len_utf8()..).unwrap_or("").is_empty()
            {
                out.push_str(REDACTED_MARKER);
                break;
            }
            continue;
        }
        let seg_end = rest.find(['&', '#']).unwrap_or(rest.len());
        let segment = rest.get(..seg_end).unwrap_or("");
        if let Some((key, _val)) = segment.split_once('=') {
            if is_sensitive_query_key(key) {
                out.push_str(key);
                out.push('=');
                out.push_str(REDACTED_MARKER);
            } else {
                out.push_str(segment);
            }
        } else if in_fragment && redact_pair_fragment && !segment.is_empty() {
            out.push_str(REDACTED_MARKER);
        } else {
            out.push_str(segment);
        }
        pos = pos.saturating_add(seg_end);
    }

    out
}

fn is_sensitive_query_key(key: &str) -> bool {
    let trimmed = key.trim();
    SENSITIVE_QUERY_KEYS
        .iter()
        .any(|k| trimmed.eq_ignore_ascii_case(k))
        || is_sensitive_key_name(trimmed)
}

fn is_sensitive_key_name(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .map(|c| {
            if c == '-' {
                '_'
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect();
    if SENSITIVE_EXACT_KEYS
        .iter()
        .any(|&exact| normalized == exact)
    {
        return true;
    }
    SENSITIVE_KEY_SUFFIXES
        .iter()
        .any(|&suffix| normalized.ends_with(suffix))
}

fn try_redact_header(rest: &str) -> Option<(usize, String)> {
    const AUTH_HEADERS: [&str; 2] = ["authorization:", "proxy-authorization:"];
    const FULL_LINE_HEADERS: [&str; 6] = [
        "cookie:",
        "set-cookie:",
        "x-api-key:",
        "x-auth-token:",
        "x-session-id:",
        "x-csrf-token:",
    ];

    for hdr in AUTH_HEADERS {
        if let Some(prefix) = rest.get(..hdr.len())
            && prefix.eq_ignore_ascii_case(hdr)
        {
            let after_colon = rest.get(hdr.len()..).unwrap_or("");
            let line_end = find_header_value_end(after_colon);
            let value_raw = after_colon.get(..line_end).unwrap_or("");
            let leading_ws_len = value_raw.len().saturating_sub(value_raw.trim_start().len());
            let ws = value_raw.get(..leading_ws_len).unwrap_or("");
            let trimmed = value_raw.get(leading_ws_len..).unwrap_or("");

            let replacement = if let Some((scheme, tail)) = split_ws_once(trimmed)
                && !tail.trim().is_empty()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                format!("{prefix}{ws}{scheme} {REDACTED_MARKER}")
            } else {
                format!("{prefix}{ws}{REDACTED_MARKER}")
            };
            return Some((hdr.len().saturating_add(line_end), replacement));
        }
    }

    for hdr in FULL_LINE_HEADERS {
        if let Some(prefix) = rest.get(..hdr.len())
            && prefix.eq_ignore_ascii_case(hdr)
        {
            let after_colon = rest.get(hdr.len()..).unwrap_or("");
            let line_end = find_header_value_end(after_colon);
            let value_raw = after_colon.get(..line_end).unwrap_or("");
            let leading_ws_len = value_raw.len().saturating_sub(value_raw.trim_start().len());
            let ws = value_raw.get(..leading_ws_len).unwrap_or("");
            let replacement = format!("{prefix}{ws}{REDACTED_MARKER}");
            return Some((hdr.len().saturating_add(line_end), replacement));
        }
    }

    None
}

fn find_header_value_end(after_colon: &str) -> usize {
    let mut end = 0_usize;
    for ch in after_colon.chars() {
        if matches!(ch, '\r' | '\n') {
            break;
        }
        end = end.saturating_add(ch.len_utf8());
    }
    end
}

fn split_ws_once(s: &str) -> Option<(&str, &str)> {
    let ws_idx = s.find([' ', '\t'])?;
    Some((s.get(..ws_idx)?, s.get(ws_idx..)?))
}

fn try_redact_inline_bearer(rest: &str) -> Option<(usize, String)> {
    let prefix = rest.get(..6)?;
    if !prefix.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let after = rest.get(6..)?;
    let ws_len = after
        .len()
        .saturating_sub(after.trim_start_matches([' ', '\t']).len());
    if ws_len == 0 {
        return None;
    }
    let ws = after.get(..ws_len)?;
    let val_start = after.get(ws_len..)?;
    if val_start.starts_with(REDACTED_MARKER) {
        return None;
    }
    let tok_len = find_unquoted_token_end(val_start);
    if tok_len == 0 {
        return None;
    }
    Some((
        6_usize.saturating_add(ws_len).saturating_add(tok_len),
        format!("{prefix}{ws}{REDACTED_MARKER}"),
    ))
}

fn try_redact_key_value(rest: &str) -> Option<(usize, String)> {
    // Allow optional opening quote (or escaped `\"` / `\'` from Rust `{:?}` / JSON logs).
    let (open_delim, after_open) = if let Some(s) = rest.strip_prefix("\\\"") {
        (Some("\\\""), s)
    } else if let Some(s) = rest.strip_prefix("\\'") {
        (Some("\\'"), s)
    } else if let Some(s) = rest.strip_prefix('"') {
        (Some("\""), s)
    } else if let Some(s) = rest.strip_prefix('\'') {
        (Some("'"), s)
    } else {
        (None, rest)
    };

    let mut key_len = 0_usize;
    for ch in after_open.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            key_len = key_len.saturating_add(ch.len_utf8());
            if key_len > 64 {
                return None;
            }
        } else {
            break;
        }
    }
    if key_len == 0 {
        return None;
    }
    let key = after_open.get(..key_len)?;
    if !is_sensitive_key_name(key) {
        return None;
    }

    let mut cursor = key_len;
    let close_delim = if let Some(delim) = open_delim {
        let tail = after_open.get(cursor..)?;
        if !tail.starts_with(delim) {
            return None;
        }
        cursor = cursor.saturating_add(delim.len());
        delim
    } else {
        ""
    };

    let after_key = after_open.get(cursor..)?;
    let mut sep_ws_before = 0_usize;
    if open_delim.is_some() {
        sep_ws_before = after_key
            .len()
            .saturating_sub(after_key.trim_start_matches([' ', '\t']).len());
    }
    let at_sep = after_key.get(sep_ws_before..)?;
    let sep = at_sep.chars().next()?;
    if sep != '=' && sep != ':' {
        return None;
    }
    if sep == ':' && open_delim.is_none() {
        // Require at least one horizontal space after `:` in unquoted text (avoids URLs/paths).
        let after_colon = at_sep.get(1..)?;
        if !after_colon.starts_with([' ', '\t']) {
            return None;
        }
    }

    let after_sep = at_sep.get(1..)?;
    let ws_after_sep = after_sep
        .len()
        .saturating_sub(after_sep.trim_start_matches([' ', '\t']).len());
    let val_slice = after_sep.get(ws_after_sep..)?;

    let (val_consumed, val_replacement) = redact_value_slice(val_slice)?;
    let open_len = open_delim.map_or(0_usize, str::len);
    let prefix_len = open_len
        .saturating_add(cursor)
        .saturating_add(sep_ws_before)
        .saturating_add(1)
        .saturating_add(ws_after_sep);

    let key_header = if let Some(delim) = open_delim {
        format!(
            "{delim}{key}{close_delim}{}{sep}{}",
            after_key.get(..sep_ws_before).unwrap_or(""),
            after_sep.get(..ws_after_sep).unwrap_or("")
        )
    } else {
        format!("{key}{sep}{}", after_sep.get(..ws_after_sep).unwrap_or(""))
    };

    Some((
        prefix_len.saturating_add(val_consumed),
        format!("{key_header}{val_replacement}"),
    ))
}

fn redact_value_slice(val_slice: &str) -> Option<(usize, String)> {
    if val_slice.is_empty() {
        return None;
    }
    // Handle escaped quoted strings such as `\"secret\"` or `\'secret\'` in `{:?}` logs.
    if let Some((delim, inner)) = val_slice
        .strip_prefix("\\\"")
        .map(|s| ("\\\"", s))
        .or_else(|| val_slice.strip_prefix("\\'").map(|s| ("\\'", s)))
    {
        let mut inner_len = 0_usize;
        let mut found_close = false;
        while let Some(rem) = inner.get(inner_len..) {
            if rem.is_empty() || rem.starts_with(['\r', '\n']) {
                break;
            }
            if rem.starts_with(delim) {
                found_close = true;
                break;
            }
            if rem.starts_with("\\\\") {
                inner_len = inner_len.saturating_add(2);
                continue;
            }
            let Some(ch) = rem.chars().next() else {
                break;
            };
            inner_len = inner_len.saturating_add(ch.len_utf8());
        }
        let consumed = delim
            .len()
            .saturating_add(inner_len)
            .saturating_add(if found_close { delim.len() } else { 0 });
        let inner_val = inner.get(..inner_len).unwrap_or("");
        if inner_val == REDACTED_MARKER {
            return None;
        }
        let rep = if found_close {
            format!("{delim}{REDACTED_MARKER}{delim}")
        } else {
            format!("{delim}{REDACTED_MARKER}")
        };
        return Some((consumed, rep));
    }
    if let Some(q) = val_slice.chars().next()
        && (q == '"' || q == '\'')
    {
        let inner = val_slice.get(1..)?;
        let mut inner_len = 0_usize;
        let mut escaped = false;
        let mut found_close = false;
        for ch in inner.chars() {
            if matches!(ch, '\r' | '\n') {
                break;
            }
            if escaped {
                escaped = false;
                inner_len = inner_len.saturating_add(ch.len_utf8());
                continue;
            }
            if ch == '\\' {
                escaped = true;
                inner_len = inner_len.saturating_add(1);
                continue;
            }
            if ch == q {
                found_close = true;
                break;
            }
            inner_len = inner_len.saturating_add(ch.len_utf8());
        }
        let consumed = 1_usize
            .saturating_add(inner_len)
            .saturating_add(usize::from(found_close));
        let inner_val = inner.get(..inner_len).unwrap_or("");
        if inner_val == REDACTED_MARKER {
            return None;
        }
        let rep = if found_close {
            format!("{q}{REDACTED_MARKER}{q}")
        } else {
            format!("{q}{REDACTED_MARKER}")
        };
        return Some((consumed, rep));
    }

    let tok_len = find_unquoted_token_end(val_slice);
    if tok_len == 0 {
        return None;
    }
    let tok = val_slice.get(..tok_len)?;
    if matches!(tok, "null" | "true" | "false" | "[REDACTED]") {
        return None;
    }
    Some((tok_len, REDACTED_MARKER.to_owned()))
}

fn find_unquoted_token_end(s: &str) -> usize {
    let mut end = 0_usize;
    for ch in s.chars() {
        if ch.is_ascii_whitespace()
            || matches!(
                ch,
                '&' | '#' | ',' | ';' | ')' | ']' | '}' | '>' | '"' | '\''
            )
        {
            break;
        }
        end = end.saturating_add(ch.len_utf8());
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_pair_fragments_cookie_quotes_and_session_tokens() {
        let pair_full = redact_sensitive(
            "pairing at https://192.168.1.50:8443/pair?fp=a1b2c3#SecretOneTimeCode99 done",
        );
        assert!(pair_full.contains("https://192.168.1.50:8443/pair?fp=a1b2c3#[REDACTED]"));
        assert!(!pair_full.contains("SecretOneTimeCode99"));

        let pair_rel = redact_sensitive("GET /pair?fp=deadbeef#OneTimeSecret HTTP/1.1");
        assert!(pair_rel.contains("/pair?fp=deadbeef#[REDACTED]"));
        assert!(!pair_rel.contains("OneTimeSecret"));

        let cookie_line = redact_sensitive(
            "Cookie: theme=\"dark\"; bt_session=SuperSecretSession123\r\nX-Next: ok",
        );
        assert!(!cookie_line.contains("SuperSecretSession123"));
        assert!(cookie_line.contains("X-Next: ok"));

        let kv = redact_sensitive("BT_SESSION=sess_xyz cookie_value=\"opaque_val\"");
        assert!(!kv.contains("sess_xyz"));
        assert!(!kv.contains("opaque_val"));
    }

    #[test]
    fn redacts_ipv6_urls_escaped_debug_json_php_announce_and_suffix_query_keys() {
        let ipv6_pair =
            redact_sensitive("pairing at https://[fd00::1]:8443/pair?fp=abc123#OneTimeSecret99 ok");
        assert!(ipv6_pair.contains("https://[fd00::1]:8443/pair?fp=abc123#[REDACTED]"));
        assert!(!ipv6_pair.contains("OneTimeSecret99"));

        let ipv6_tracker = redact_sensitive(
            "http://[2001:db8::1]:8080/0123456789abcdef0123456789abcdef/announce?pid=PidSecret88",
        );
        assert!(!ipv6_tracker.contains("0123456789abcdef0123456789abcdef"));
        assert!(!ipv6_tracker.contains("PidSecret88"));

        let escaped = redact_sensitive(
            r#"payload="{\"passkey\": \"EscapedPass99\", \"url\": \"https://t.org/announce/0123456789abcdef0123456789abcdef\"}""#,
        );
        assert!(!escaped.contains("EscapedPass99"));
        assert!(!escaped.contains("0123456789abcdef0123456789abcdef"));

        let php = redact_sensitive("https://priv.org/announce.php/SecretPhpPasskey1234567890 ok");
        assert!(!php.contains("SecretPhpPasskey1234567890"));

        let suffix = redact_sensitive(
            "https://hooks.example/notify?webhook_secret=WhSec99&auth_key=Ak88&user_token=Ut77",
        );
        assert!(!suffix.contains("WhSec99"));
        assert!(!suffix.contains("Ak88"));
        assert!(!suffix.contains("Ut77"));
    }
}
