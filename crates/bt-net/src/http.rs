//! Unified `CompartmentTransport` HTTP/HTTPS client.
//!
//! Routes 100% of HTTP/HTTPS requests through [`NetTransport`] with strict
//! `rustls` TLS verification, incremental O(N) HTTP/1.1 & chunked decoding,
//! per-`(compartment, isolation_scope, origin)` connection pooling,
//! compartment-rechecked redirects, HTTPS->HTTP downgrade prevention,
//! cross-origin credential stripping, bounded response bodies, and privacy
//! `User-Agent` rules.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::dns::{parse_http_status_code, split_host_port};
use crate::privacy::{PrivacyPolicy, compartment_identity_tag, effective_user_agent};
use crate::socks5::encode_base64;
use crate::ssrf::{HttpSsrfPolicy, check_ssrf_hostname, check_ssrf_ip};
use crate::tls::{RustlsTransportStream, StrictTlsConfig, write_all_stream};
use crate::{
    AddressFamilyPolicy, CompartmentPolicy, DnsError, NetError, NetTransport, TargetEndpoint,
    TransportStream,
};

/// Default maximum redirect hops followed by [`CompartmentHttpClient`].
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
/// Default maximum HTTP response body (`4 MiB`).
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum HTTP response header block (`16 KiB`).
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Default HTTP request timeout (`15 s`).
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 15_000;
/// Maximum per-target dial sub-timeout when multiple resolved targets are available (`5 s`).
const DEFAULT_PER_TARGET_CONNECT_TIMEOUT_MS: u64 = 5_000;
/// Maximum entries retained in [`HttpDnsCache`].
const MAX_HTTP_DNS_CACHE_ENTRIES: usize = 256;
/// Maximum size of a single chunk-size or trailer line in [`ChunkedDecoder`].
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
/// Maximum total trailer bytes after the terminating `0` chunk.
const MAX_CHUNK_TRAILER_BYTES: usize = 16 * 1024;
/// Default idle TTL for pooled keep-alive HTTP/TLS connections.
const DEFAULT_POOL_IDLE_TTL: Duration = Duration::from_secs(30);
/// Default max idle connections kept per [`HttpPoolKey`].
const DEFAULT_MAX_IDLE_PER_KEY: usize = 2;
/// Default total idle connections kept across all keys in one [`HttpConnectionPool`].
const DEFAULT_MAX_TOTAL_IDLE: usize = 32;

/// HTTP method supported by [`CompartmentHttpClient`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Head,
}

impl HttpMethod {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Head => "HEAD",
        }
    }

    const fn is_idempotent(self) -> bool {
        matches!(self, Self::Get | Self::Head)
    }
}

/// Outbound HTTP/HTTPS request executed strictly through [`NetTransport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub is_private_torrent: bool,
}

impl HttpRequest {
    /// Creates an HTTP `GET` request for `url`.
    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
            is_private_torrent: false,
        }
    }

    /// Creates an HTTP `POST` request for `url` with `body`.
    #[must_use]
    pub fn post(url: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: Vec::new(),
            body,
            is_private_torrent: false,
        }
    }
}

/// Parsed HTTP/HTTPS response returned by [`CompartmentHttpClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub final_url: String,
}

/// Low-level parsed HTTP/1.1 response from [`read_http_response_incremental`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub keep_alive: bool,
}

/// Validates and sanitizes an HTTP request target (`path?query`), stripping any
/// `#fragment` and rejecting spaces, control bytes (`b <= 0x20 || b == 0x7F`), or empty paths.
pub fn validate_http_request_target(target: &str) -> Result<String, NetError> {
    let without_fragment = target.split('#').next().unwrap_or(target);
    if without_fragment.is_empty()
        || !without_fragment.starts_with('/')
        || without_fragment.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(NetError::InvalidEndpoint(format!(
            "HTTP request target contains invalid whitespace/control characters: '{target}'"
        )));
    }
    Ok(without_fragment.to_owned())
}

/// Validates an HTTP header name and value against request-splitting / CTL injection.
pub fn validate_http_header(name: &str, value: &str) -> Result<(), NetError> {
    if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
        return Err(NetError::InvalidEndpoint(
            "HTTP header name contains invalid characters".to_owned(),
        ));
    }
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(NetError::InvalidEndpoint(
            "HTTP header value contains CRLF or NUL injection characters".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkState {
    ReadingSize,
    ReadingData { remaining: usize },
    ReadingDataCr,
    ReadingDataLf,
    ReadingTrailers,
    Done,
}

/// Incremental O(N) HTTP/1.1 `Transfer-Encoding: chunked` decoder with strict CRLF
/// framing, bounded size/trailer buffers, and `max_body_bytes` enforcement.
pub struct ChunkedDecoder {
    max_body_bytes: usize,
    out: Vec<u8>,
    state: ChunkState,
    line_buf: Vec<u8>,
    trailer_bytes: usize,
}

impl ChunkedDecoder {
    /// Creates a new incremental chunked decoder capped at `max_body_bytes`.
    #[must_use]
    pub fn new(max_body_bytes: usize) -> Self {
        Self {
            max_body_bytes,
            out: Vec::new(),
            state: ChunkState::ReadingSize,
            line_buf: Vec::new(),
            trailer_bytes: 0,
        }
    }

    /// Returns `true` when the terminating `0\r\n` chunk and trailers have been parsed.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        matches!(self.state, ChunkState::Done)
    }

    /// Consumes the decoder and returns the decoded body bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.out
    }

    /// Feeds a byte slice incrementally into the decoder, returning `(done, consumed_bytes)`.
    pub fn feed(&mut self, input: &[u8]) -> Result<(bool, usize), NetError> {
        let mut pos = 0_usize;
        while pos < input.len() {
            match self.state {
                ChunkState::Done => return Ok((true, pos)),
                ChunkState::ReadingSize => {
                    let Some(rest) = input.get(pos..) else {
                        break;
                    };
                    if let Some(lf_rel) = rest.iter().position(|&b| b == b'\n') {
                        let slice_end = pos.saturating_add(lf_rel).saturating_add(1);
                        let Some(part) = input.get(pos..slice_end) else {
                            return Err(NetError::InvalidEndpoint(
                                "chunk header slice bounds error".to_owned(),
                            ));
                        };
                        if self.line_buf.len().saturating_add(part.len()) > MAX_CHUNK_LINE_BYTES {
                            return Err(NetError::InvalidEndpoint(
                                "HTTP chunk size line exceeds limit".to_owned(),
                            ));
                        }
                        self.line_buf.extend_from_slice(part);
                        pos = slice_end;

                        if !self.line_buf.ends_with(b"\r\n") {
                            return Err(NetError::InvalidEndpoint(
                                "HTTP chunk size line missing CRLF".to_owned(),
                            ));
                        }
                        let raw_len = self.line_buf.len().saturating_sub(2);
                        let line_bytes = self.line_buf.get(..raw_len).unwrap_or(&[]);
                        let line_str = core::str::from_utf8(line_bytes).map_err(|_| {
                            NetError::InvalidEndpoint("HTTP chunk size line not UTF-8".to_owned())
                        })?;
                        let hex_part = line_str.split(';').next().unwrap_or("").trim();
                        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(NetError::InvalidEndpoint(format!(
                                "invalid HTTP chunk size '{hex_part}'"
                            )));
                        }
                        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
                            NetError::InvalidEndpoint(format!(
                                "overflowing HTTP chunk size '{hex_part}'"
                            ))
                        })?;
                        self.line_buf.clear();
                        if chunk_len == 0 {
                            self.state = ChunkState::ReadingTrailers;
                        } else {
                            let next_total =
                                self.out.len().checked_add(chunk_len).ok_or_else(|| {
                                    NetError::PolicyRejected(
                                        "HTTP chunked body size overflow".to_owned(),
                                    )
                                })?;
                            if next_total > self.max_body_bytes {
                                return Err(NetError::PolicyRejected(
                                    "HTTP chunked body exceeds max limit".to_owned(),
                                ));
                            }
                            self.state = ChunkState::ReadingData {
                                remaining: chunk_len,
                            };
                        }
                    } else {
                        if self.line_buf.len().saturating_add(rest.len()) > MAX_CHUNK_LINE_BYTES {
                            return Err(NetError::InvalidEndpoint(
                                "HTTP chunk size line exceeds limit".to_owned(),
                            ));
                        }
                        self.line_buf.extend_from_slice(rest);
                        pos = input.len();
                    }
                }
                ChunkState::ReadingData { remaining } => {
                    let avail = input.len().saturating_sub(pos);
                    let take = remaining.min(avail);
                    let end = pos.saturating_add(take);
                    let Some(slice) = input.get(pos..end) else {
                        return Err(NetError::InvalidEndpoint(
                            "chunk payload slice bounds error".to_owned(),
                        ));
                    };
                    self.out.extend_from_slice(slice);
                    pos = end;
                    let left = remaining.saturating_sub(take);
                    if left == 0 {
                        self.state = ChunkState::ReadingDataCr;
                    } else {
                        self.state = ChunkState::ReadingData { remaining: left };
                    }
                }
                ChunkState::ReadingDataCr => {
                    let Some(&b) = input.get(pos) else {
                        break;
                    };
                    if b != b'\r' {
                        return Err(NetError::InvalidEndpoint(
                            "missing CR after HTTP chunk payload".to_owned(),
                        ));
                    }
                    pos = pos.saturating_add(1);
                    self.state = ChunkState::ReadingDataLf;
                }
                ChunkState::ReadingDataLf => {
                    let Some(&b) = input.get(pos) else {
                        break;
                    };
                    if b != b'\n' {
                        return Err(NetError::InvalidEndpoint(
                            "missing LF after HTTP chunk payload".to_owned(),
                        ));
                    }
                    pos = pos.saturating_add(1);
                    self.state = ChunkState::ReadingSize;
                }
                ChunkState::ReadingTrailers => {
                    let Some(rest) = input.get(pos..) else {
                        break;
                    };
                    if let Some(lf_rel) = rest.iter().position(|&b| b == b'\n') {
                        let slice_end = pos.saturating_add(lf_rel).saturating_add(1);
                        let Some(part) = input.get(pos..slice_end) else {
                            return Err(NetError::InvalidEndpoint(
                                "chunk trailer slice bounds error".to_owned(),
                            ));
                        };
                        self.trailer_bytes = self.trailer_bytes.saturating_add(part.len());
                        if self.trailer_bytes > MAX_CHUNK_TRAILER_BYTES {
                            return Err(NetError::PolicyRejected(
                                "HTTP chunked trailers exceed max limit".to_owned(),
                            ));
                        }
                        if self.line_buf.len().saturating_add(part.len()) > MAX_CHUNK_LINE_BYTES {
                            return Err(NetError::InvalidEndpoint(
                                "HTTP chunked trailer line exceeds limit".to_owned(),
                            ));
                        }
                        self.line_buf.extend_from_slice(part);
                        pos = slice_end;

                        if !self.line_buf.ends_with(b"\r\n") {
                            return Err(NetError::InvalidEndpoint(
                                "HTTP chunked trailer missing CRLF".to_owned(),
                            ));
                        }
                        if self.line_buf.len() == 2 {
                            self.line_buf.clear();
                            self.state = ChunkState::Done;
                            return Ok((true, pos));
                        }
                        self.line_buf.clear();
                    } else {
                        self.trailer_bytes = self.trailer_bytes.saturating_add(rest.len());
                        if self.trailer_bytes > MAX_CHUNK_TRAILER_BYTES {
                            return Err(NetError::PolicyRejected(
                                "HTTP chunked trailers exceed max limit".to_owned(),
                            ));
                        }
                        if self.line_buf.len().saturating_add(rest.len()) > MAX_CHUNK_LINE_BYTES {
                            return Err(NetError::InvalidEndpoint(
                                "HTTP chunked trailer line exceeds limit".to_owned(),
                            ));
                        }
                        self.line_buf.extend_from_slice(rest);
                        pos = input.len();
                    }
                }
            }
        }
        Ok((self.is_done(), pos))
    }
}

/// Reads an HTTP/1.1 response header and bounded body incrementally in O(N) time
/// over any [`TransportStream`], enforcing Content-Length/Transfer-Encoding anti-smuggling
/// rules and determining connection keep-alive eligibility.
pub async fn read_http_response_incremental(
    stream: &mut dyn TransportStream,
    max_header_bytes: usize,
    max_body_bytes: usize,
    is_head: bool,
) -> Result<RawHttpResponse, NetError> {
    let mut raw = Vec::new();
    let mut scan_from = 0_usize;
    let header_end = loop {
        if raw.len() > max_header_bytes {
            return Err(NetError::InvalidEndpoint(format!(
                "HTTP response header exceeds {max_header_bytes} byte limit"
            )));
        }
        if let Some(tail) = raw.get(scan_from..)
            && let Some(rel) = tail.windows(4).position(|w| w == b"\r\n\r\n")
        {
            break scan_from.saturating_add(rel);
        }
        scan_from = raw.len().saturating_sub(3);

        let mut tmp = [0_u8; 4096];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(NetError::ConnectionReset);
        }
        if let Some(slice) = tmp.get(..n) {
            raw.extend_from_slice(slice);
        }
    };

    let head_bytes = raw
        .get(..header_end)
        .ok_or_else(|| NetError::InvalidEndpoint("HTTP header bounds error".to_owned()))?;
    let head_str = core::str::from_utf8(head_bytes)
        .map_err(|_| NetError::InvalidEndpoint("HTTP header not valid UTF-8".to_owned()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| NetError::InvalidEndpoint("missing HTTP status line".to_owned()))?;
    let status = parse_http_status_code(status_line)?;
    let is_http_1_1 = status_line
        .split_whitespace()
        .next()
        .is_some_and(|p| p.eq_ignore_ascii_case("HTTP/1.1"));

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(NetError::InvalidEndpoint(
                "malformed HTTP response header line".to_owned(),
            ));
        };
        let name = k.trim();
        let val = v.trim();
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(NetError::InvalidEndpoint(
                "invalid HTTP response header name".to_owned(),
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let parsed_len = val.parse::<usize>().map_err(|_| {
                NetError::InvalidEndpoint(format!("invalid Content-Length '{val}'"))
            })?;
            if let Some(prev) = content_length
                && prev != parsed_len
            {
                return Err(NetError::InvalidEndpoint(
                    "conflicting duplicate Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(parsed_len);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            let lower = val.to_ascii_lowercase();
            let tokens: Vec<&str> = lower
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.last() == Some(&"chunked") {
                is_chunked = true;
            } else {
                return Err(NetError::InvalidEndpoint(format!(
                    "unsupported Transfer-Encoding '{val}'"
                )));
            }
        } else if name.eq_ignore_ascii_case("connection") {
            for tok in val.split(',').map(str::trim) {
                if tok.eq_ignore_ascii_case("close") {
                    conn_close = true;
                } else if tok.eq_ignore_ascii_case("keep-alive") {
                    conn_keep_alive = true;
                }
            }
        }
        headers.push((name.to_owned(), val.to_owned()));
    }

    if is_chunked && content_length.is_some() {
        return Err(NetError::InvalidEndpoint(
            "ambiguous Content-Length and Transfer-Encoding headers".to_owned(),
        ));
    }

    let mut keep_alive = if conn_close {
        false
    } else if is_http_1_1 {
        true
    } else {
        conn_keep_alive
    };

    let body_start = header_end.saturating_add(4);
    let initial_body = raw.get(body_start..).unwrap_or(&[]);

    if is_head || matches!(status, 204 | 304) {
        if !initial_body.is_empty() {
            keep_alive = false;
        }
        return Ok(RawHttpResponse {
            status,
            headers,
            body: Vec::new(),
            keep_alive,
        });
    }

    // For redirect status codes with no framing headers, don't stall waiting for EOF.
    if matches!(status, 301 | 302 | 303 | 307 | 308) && !is_chunked && content_length.is_none() {
        return Ok(RawHttpResponse {
            status,
            headers,
            body: Vec::new(),
            keep_alive: false,
        });
    }

    if is_chunked {
        let mut decoder = ChunkedDecoder::new(max_body_bytes);
        let (done, consumed) = decoder.feed(initial_body)?;
        if done {
            if consumed < initial_body.len() {
                keep_alive = false;
            }
            return Ok(RawHttpResponse {
                status,
                headers,
                body: decoder.into_bytes(),
                keep_alive,
            });
        }
        let mut tmp = [0_u8; 8192];
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(NetError::ConnectionReset);
            }
            let Some(slice) = tmp.get(..n) else {
                continue;
            };
            let (done, consumed) = decoder.feed(slice)?;
            if done {
                if consumed < slice.len() {
                    keep_alive = false;
                }
                return Ok(RawHttpResponse {
                    status,
                    headers,
                    body: decoder.into_bytes(),
                    keep_alive,
                });
            }
        }
    }

    if let Some(expected_len) = content_length {
        if expected_len > max_body_bytes {
            return Err(NetError::PolicyRejected(format!(
                "HTTP Content-Length {expected_len} exceeds limit {max_body_bytes}"
            )));
        }
        let mut body = Vec::with_capacity(expected_len.min(64 * 1024));
        if initial_body.len() > expected_len {
            keep_alive = false;
            if let Some(head) = initial_body.get(..expected_len) {
                body.extend_from_slice(head);
            }
            return Ok(RawHttpResponse {
                status,
                headers,
                body,
                keep_alive,
            });
        }
        body.extend_from_slice(initial_body);
        let mut tmp = [0_u8; 8192];
        while body.len() < expected_len {
            let remaining = expected_len.saturating_sub(body.len());
            let read_cap = remaining.min(tmp.len());
            let Some(dst) = tmp.get_mut(..read_cap) else {
                break;
            };
            let n = stream.read(dst).await?;
            if n == 0 {
                return Err(NetError::ConnectionReset);
            }
            if let Some(slice) = dst.get(..n) {
                body.extend_from_slice(slice);
            }
        }
        return Ok(RawHttpResponse {
            status,
            headers,
            body,
            keep_alive,
        });
    }

    // EOF-delimited body cannot be pooled safely.
    let mut body = Vec::new();
    if initial_body.len() > max_body_bytes {
        return Err(NetError::PolicyRejected(format!(
            "HTTP body exceeds limit {max_body_bytes}"
        )));
    }
    body.extend_from_slice(initial_body);
    let mut tmp = [0_u8; 8192];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        if let Some(slice) = tmp.get(..n) {
            let next_len = body
                .len()
                .checked_add(slice.len())
                .ok_or_else(|| NetError::PolicyRejected("HTTP body size overflow".to_owned()))?;
            if next_len > max_body_bytes {
                return Err(NetError::PolicyRejected(format!(
                    "HTTP body exceeds limit {max_body_bytes}"
                )));
            }
            body.extend_from_slice(slice);
        }
    }
    Ok(RawHttpResponse {
        status,
        headers,
        body,
        keep_alive: false,
    })
}

/// Isolation key for pooled keep-alive HTTP/TLS connections.
///
/// Keying on `(compartment_tag, isolation_scope, is_https, host, port, pinned_ip)` guarantees
/// that pooled sockets are never shared across compartments, private-tracker origins, or torrents.
/// [`CompartmentHttpClient`] sets `pinned_ip` to the SSRF-validated address the socket was
/// dialed to, so a keep-alive socket is only reused for a hop that validated that same address.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpPoolKey {
    pub compartment_tag: String,
    pub isolation_scope: String,
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub pinned_ip: Option<IpAddr>,
}

struct PooledStreamEntry {
    stream: Box<dyn TransportStream>,
    inserted_at: Instant,
}

struct PoolInner {
    idle: BTreeMap<HttpPoolKey, VecDeque<PooledStreamEntry>>,
    total_idle: usize,
}

/// Bounded keep-alive HTTP/TLS connection pool isolated by [`HttpPoolKey`].
pub struct HttpConnectionPool {
    inner: Mutex<PoolInner>,
    idle_ttl: Duration,
    max_idle_per_key: usize,
    max_total_idle: usize,
    generation: std::sync::atomic::AtomicU64,
}

impl Default for HttpConnectionPool {
    fn default() -> Self {
        Self::new(
            DEFAULT_POOL_IDLE_TTL,
            DEFAULT_MAX_IDLE_PER_KEY,
            DEFAULT_MAX_TOTAL_IDLE,
        )
    }
}

impl HttpConnectionPool {
    /// Creates a bounded connection pool.
    #[must_use]
    pub fn new(idle_ttl: Duration, max_idle_per_key: usize, max_total_idle: usize) -> Self {
        Self {
            inner: Mutex::new(PoolInner {
                idle: BTreeMap::new(),
                total_idle: 0,
            }),
            idle_ttl,
            max_idle_per_key,
            max_total_idle,
            generation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Returns the monotonic pool clear generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Checks out a non-expired idle stream for `key`, discarding any pooled
    /// stream whose kernel interface binding verification fails.
    ///
    /// Releases the internal pool mutex before calling `verify_binding()` so
    /// re-entrant watcher teardowns invoking [`Self::clear`] cannot self-deadlock.
    pub fn checkout(&self, key: &HttpPoolKey) -> Option<Box<dyn TransportStream>> {
        loop {
            let entry = {
                let now = Instant::now();
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Self::evict_expired_locked(&mut guard, self.idle_ttl, now);
                let (entry, is_empty) = {
                    let queue = guard.idle.get_mut(key)?;
                    let entry = queue.pop_front()?;
                    (entry, queue.is_empty())
                };
                guard.total_idle = guard.total_idle.saturating_sub(1);
                if is_empty {
                    guard.idle.remove(key);
                }
                entry
            };
            if entry.stream.verify_binding().is_ok() {
                return Some(entry.stream);
            }
        }
    }

    /// Returns a clean keep-alive stream to the pool if within capacity bounds and
    /// `self.generation()` still equals `expected_gen`.
    pub fn checkin_for_generation(
        &self,
        key: HttpPoolKey,
        stream: Box<dyn TransportStream>,
        expected_gen: u64,
    ) {
        if self.max_idle_per_key == 0 || self.max_total_idle == 0 {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.generation.load(std::sync::atomic::Ordering::Acquire) != expected_gen {
            return;
        }
        Self::evict_expired_locked(&mut guard, self.idle_ttl, now);
        if guard.total_idle >= self.max_total_idle {
            return;
        }
        let queue_len = guard.idle.get(&key).map_or(0, VecDeque::len);
        if queue_len >= self.max_idle_per_key {
            return;
        }
        guard
            .idle
            .entry(key)
            .or_default()
            .push_back(PooledStreamEntry {
                stream,
                inserted_at: now,
            });
        guard.total_idle = guard.total_idle.saturating_add(1);
    }

    /// Returns a clean keep-alive stream to the pool at the current generation.
    pub fn checkin(&self, key: HttpPoolKey, stream: Box<dyn TransportStream>) {
        self.checkin_for_generation(key, stream, self.generation());
    }

    /// Returns the number of idle streams currently cached across all keys.
    #[must_use]
    pub fn idle_count(&self) -> usize {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::evict_expired_locked(&mut guard, self.idle_ttl, Instant::now());
        guard.total_idle
    }

    /// Drops all idle keep-alive streams from the pool and advances its clear generation.
    pub fn clear(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        guard.idle.clear();
        guard.total_idle = 0;
    }

    fn evict_expired_locked(guard: &mut PoolInner, ttl: Duration, now: Instant) {
        let mut removed = 0_usize;
        guard.idle.retain(|_, q| {
            q.retain(|entry| {
                let keep = now.saturating_duration_since(entry.inserted_at) <= ttl;
                if !keep {
                    removed = removed.saturating_add(1);
                }
                keep
            });
            !q.is_empty()
        });
        guard.total_idle = guard.total_idle.saturating_sub(removed);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedHttpUrl {
    is_https: bool,
    userinfo: Option<String>,
    host: String,
    port: u16,
    path_and_query: String,
}

impl ParsedHttpUrl {
    fn origin(&self) -> (bool, String, u16) {
        (self.is_https, self.host.to_ascii_lowercase(), self.port)
    }

    fn host_header(&self) -> String {
        let default_port = if self.is_https { 443 } else { 80 };
        let formatted = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            formatted
        } else {
            format!("{formatted}:{port}", port = self.port)
        }
    }

    fn canonical_url_no_userinfo(&self) -> String {
        let scheme = if self.is_https { "https" } else { "http" };
        format!("{scheme}://{}{}", self.host_header(), self.path_and_query)
    }
}

/// One destination a single HTTP hop may dial after SSRF validation.
struct ValidatedHopTarget {
    endpoint: TargetEndpoint,
    /// The validated address the socket is pinned to, or `None` when only the proxy can
    /// resolve the hostname (`proxy_hostnames = true`).
    pinned_ip: Option<IpAddr>,
}

/// Unified HTTP/HTTPS client bound strictly to a [`NetTransport`] compartment.
///
/// ## SSRF Protection
/// The initial request **and every redirect hop** are validated against an
/// [`HttpSsrfPolicy`] (default [`HttpSsrfPolicy::PublicOnly`]): the hop's hostname is resolved
/// through the compartment's own DNS, the hop is refused if *any* resolved address is
/// restricted, and the socket is then dialed to the validated address itself, so there is no
/// second resolution an attacker-controlled DNS server could answer differently.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct HttpDnsCacheKey {
    compartment_tag: String,
    host: String,
    family_code: u8,
}

struct HttpDnsCacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
    seq: u64,
}

#[derive(Default)]
struct HttpDnsCacheInner {
    entries: BTreeMap<HttpDnsCacheKey, HttpDnsCacheEntry>,
    next_seq: u64,
}

#[derive(Default)]
struct HttpDnsCache {
    inner: Mutex<HttpDnsCacheInner>,
}

impl HttpDnsCache {
    fn lookup(&self, key: &HttpDnsCacheKey, now: Instant) -> Option<Vec<IpAddr>> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.retain(|_, entry| now < entry.expires_at);
        guard.entries.get(key).map(|entry| entry.ips.clone())
    }

    fn insert(&self, key: HttpDnsCacheKey, ips: Vec<IpAddr>, ttl: Duration, now: Instant) {
        if ttl.is_zero() || ips.is_empty() {
            return;
        }
        let Some(expires_at) = now.checked_add(ttl) else {
            return;
        };
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.retain(|_, entry| now < entry.expires_at);
        if !guard.entries.contains_key(&key) {
            while guard.entries.len() >= MAX_HTTP_DNS_CACHE_ENTRIES {
                let oldest_key = guard
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.seq)
                    .map(|(k, _)| k.clone());
                let Some(evict_k) = oldest_key else {
                    break;
                };
                guard.entries.remove(&evict_k);
            }
        }
        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;
        guard.entries.insert(
            key,
            HttpDnsCacheEntry {
                ips,
                expires_at,
                seq,
            },
        );
    }

    fn clear(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.clear();
    }
}

pub struct CompartmentHttpClient {
    transport: Arc<dyn NetTransport>,
    tls: StrictTlsConfig,
    privacy: PrivacyPolicy,
    max_redirects: usize,
    max_body_bytes: usize,
    timeout_ms: u64,
    isolation_scope: String,
    ssrf_policy: HttpSsrfPolicy,
    pool: Arc<HttpConnectionPool>,
    dns_cache_ttl: Duration,
    dns_cache: Arc<HttpDnsCache>,
}

impl CompartmentHttpClient {
    /// Creates a unified HTTP/HTTPS client routing strictly through `transport`.
    ///
    /// `isolation_scope` names the caller's pooling domain (for example one torrent, feed, or
    /// subsystem). It is mandatory: keep-alive sockets are only reused between requests that
    /// share the compartment, this scope, and the origin, so callers that must not be linkable
    /// through a shared connection have to state different scopes rather than silently landing
    /// in one implicit shared bucket.
    #[must_use]
    pub fn new(
        transport: Arc<dyn NetTransport>,
        tls: StrictTlsConfig,
        privacy: PrivacyPolicy,
        isolation_scope: impl Into<String>,
    ) -> Self {
        Self {
            transport,
            tls,
            privacy,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
            timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
            isolation_scope: isolation_scope.into(),
            ssrf_policy: HttpSsrfPolicy::default(),
            pool: Arc::new(HttpConnectionPool::default()),
            dns_cache_ttl: Duration::ZERO,
            dns_cache: Arc::new(HttpDnsCache::default()),
        }
    }

    /// Overrides the SSRF destination policy (default [`HttpSsrfPolicy::PublicOnly`]).
    ///
    /// Pass [`HttpSsrfPolicy::AllowPrivateNetworks`] only for callers that deliberately reach
    /// loopback or LAN services; it applies to redirect hops as well.
    #[must_use]
    pub const fn with_ssrf_policy(mut self, policy: HttpSsrfPolicy) -> Self {
        self.ssrf_policy = policy;
        self
    }

    /// Configures maximum HTTP 30x redirects followed (default `5`).
    #[must_use]
    pub const fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects;
        self
    }

    /// Configures maximum buffered response body size in bytes (default `4 MiB`).
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Configures per-request timeout in milliseconds (default `15_000`).
    #[must_use]
    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = if timeout_ms == 0 { 1 } else { timeout_ms };
        self
    }

    /// Sets the pool isolation scope so unrelated callers/torrents never share pooled sockets.
    #[must_use]
    pub fn with_isolation_scope(mut self, scope: impl Into<String>) -> Self {
        self.isolation_scope = scope.into();
        self
    }

    /// Shares an existing [`HttpConnectionPool`] (still keyed strictly by compartment + isolation scope).
    #[must_use]
    pub fn with_pool(mut self, pool: Arc<HttpConnectionPool>) -> Self {
        self.pool = pool;
        self
    }

    /// Configures an optional bounded client-side DNS TTL cache for repeated HTTP calls.
    #[must_use]
    pub const fn with_dns_cache_ttl(mut self, ttl: Duration) -> Self {
        self.dns_cache_ttl = ttl;
        self
    }

    /// Returns the number of idle connections currently cached in this client's pool.
    #[must_use]
    pub fn pool_idle_count(&self) -> usize {
        self.pool.idle_count()
    }

    /// Drops all idle keep-alive connections cached in this client's pool.
    pub fn clear_pool(&self) {
        self.pool.clear();
        self.dns_cache.clear();
    }

    /// Issues an HTTP `GET` request through the compartment.
    pub async fn get(&self, url: impl Into<String>) -> Result<HttpResponse, NetError> {
        self.execute(HttpRequest::get(url)).await
    }

    /// Executes an [`HttpRequest`] enforcing TLS, timeouts, pooled keep-alive reuse,
    /// per-hop SSRF validation with address pinning, redirect compartment re-checks,
    /// HTTPS->HTTP downgrade blocking, and cross-origin credential stripping.
    pub async fn execute(&self, mut req: HttpRequest) -> Result<HttpResponse, NetError> {
        let mut current = parse_http_url(&req.url)?;
        let initial_origin = current.origin();

        for hop in 0..=self.max_redirects {
            let mut headers = req.headers.clone();
            let same_origin = current.origin() == initial_origin;
            if !same_origin {
                strip_sensitive_cross_origin_headers(&mut headers);
            } else if let Some(ref ui) = current.userinfo
                && !headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            {
                let b64 = encode_base64(ui.as_bytes());
                headers.push(("Authorization".to_owned(), format!("Basic {b64}")));
            }

            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            {
                let ua = effective_user_agent(&self.privacy, req.is_private_torrent);
                if !ua.is_empty() {
                    headers.push(("User-Agent".to_owned(), ua.to_owned()));
                }
            }

            let timeout = Duration::from_millis(self.timeout_ms);
            let resp = tokio::time::timeout(
                timeout,
                self.send_single(&current, req.method, &headers, &req.body),
            )
            .await
            .map_err(|_| NetError::TimedOut)??;

            if is_redirect_status(resp.status) {
                if hop >= self.max_redirects {
                    return Err(NetError::PolicyRejected(format!(
                        "exceeded max HTTP redirects ({})",
                        self.max_redirects
                    )));
                }
                let Some(location) = resp
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .map(|(_, v)| v.as_str())
                else {
                    return Ok(resp);
                };

                let next = resolve_redirect_url(&current, location)?;
                if next.origin() != current.origin() {
                    strip_sensitive_cross_origin_headers(&mut req.headers);
                }
                if matches!(resp.status, 301..=303) && req.method == HttpMethod::Post {
                    req.method = HttpMethod::Get;
                    req.body.clear();
                }
                current = next;
                continue;
            }
            return Ok(resp);
        }

        Err(NetError::PolicyRejected(
            "HTTP redirect loop limit reached".to_owned(),
        ))
    }

    async fn send_single(
        &self,
        url: &ParsedHttpUrl,
        method: HttpMethod,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<HttpResponse, NetError> {
        let mut wire = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            method.as_str(),
            url.path_and_query,
            url.host_header()
        );
        let mut caller_set_connection = false;
        for (k, v) in headers {
            validate_http_header(k, v)?;
            if k.eq_ignore_ascii_case("connection") {
                caller_set_connection = true;
            }
            wire.push_str(&format!("{k}: {v}\r\n"));
        }
        if !caller_set_connection {
            wire.push_str("Connection: keep-alive\r\n");
        }
        if method == HttpMethod::Post || !body.is_empty() {
            wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        wire.push_str("\r\n");

        let mut req_bytes = wire.into_bytes();
        req_bytes.extend_from_slice(body);

        // SSRF: resolve + validate this hop before touching the pool or the network, so a
        // pooled socket is only ever reused when it is pinned to an address validated *now*.
        let targets = self.resolve_validated_targets(url).await?;
        let pool_gen = self.pool.generation();

        let mut pooled: Option<(HttpPoolKey, Box<dyn TransportStream>)> = None;
        for target in &targets {
            let key = self.pool_key_for(url, target.pinned_ip);
            if let Some(stream) = self.pool.checkout(&key) {
                pooled = Some((key, stream));
                break;
            }
        }
        let max_attempts = if pooled.is_some() && method.is_idempotent() {
            2_u8
        } else {
            1_u8
        };

        for attempt in 0..max_attempts {
            let from_pool = pooled.is_some();
            let (pool_key, mut stream) = if let Some(existing) = pooled.take() {
                existing
            } else {
                self.dial_validated_target(url, &targets).await?
            };

            let write_res = write_all_stream(&mut *stream, &req_bytes).await;
            if let Err(err) = write_res {
                let _ = stream.shutdown().await;
                if from_pool
                    && attempt.saturating_add(1) < max_attempts
                    && is_retryable_pooled_error(&err)
                {
                    continue;
                }
                return Err(err);
            }
            if let Err(err) = stream.flush().await {
                let _ = stream.shutdown().await;
                if from_pool
                    && attempt.saturating_add(1) < max_attempts
                    && is_retryable_pooled_error(&err)
                {
                    continue;
                }
                return Err(err);
            }

            let read_res = read_http_response_incremental(
                &mut *stream,
                MAX_HTTP_HEADER_BYTES,
                self.max_body_bytes,
                method == HttpMethod::Head,
            )
            .await;
            match read_res {
                Ok(parsed) => {
                    if parsed.keep_alive
                        && !caller_set_connection
                        && self.pool.generation() == pool_gen
                    {
                        self.pool.checkin_for_generation(pool_key, stream, pool_gen);
                    } else {
                        let _ = stream.shutdown().await;
                    }
                    return Ok(HttpResponse {
                        status: parsed.status,
                        headers: parsed.headers,
                        body: parsed.body,
                        final_url: url.canonical_url_no_userinfo(),
                    });
                }
                Err(err) => {
                    let _ = stream.shutdown().await;
                    if from_pool
                        && attempt.saturating_add(1) < max_attempts
                        && is_retryable_pooled_error(&err)
                    {
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        Err(NetError::ConnectionReset)
    }

    fn pool_key_for(&self, url: &ParsedHttpUrl, pinned_ip: Option<IpAddr>) -> HttpPoolKey {
        HttpPoolKey {
            compartment_tag: compartment_identity_tag(self.transport.policy()),
            isolation_scope: self.isolation_scope.clone(),
            is_https: url.is_https,
            host: url.host.to_ascii_lowercase(),
            port: url.port,
            pinned_ip,
        }
    }

    /// Resolves `url`'s host through the compartment's DNS and returns the destinations this
    /// hop may dial, refusing the whole hop if any candidate address is restricted under
    /// `self.ssrf_policy`.
    async fn resolve_validated_targets(
        &self,
        url: &ParsedHttpUrl,
    ) -> Result<Vec<ValidatedHopTarget>, NetError> {
        let host = url
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = host.parse::<IpAddr>() {
            check_ssrf_ip(ip, self.ssrf_policy)?;
            return Ok(vec![ValidatedHopTarget {
                endpoint: TargetEndpoint::SocketAddr(SocketAddr::new(ip, url.port)),
                pinned_ip: Some(ip),
            }]);
        }

        let policy = self.transport.policy();
        if matches!(policy, CompartmentPolicy::Unconfigured) {
            return Err(NetError::PolicyRejected(
                "network compartment is not configured; complete initial setup".to_owned(),
            ));
        }
        // Under `proxy_hostnames = true` (and I2P) local DNS is forbidden by the compartment:
        // only the name itself can be vetted here, the tunnel endpoint resolves it.
        let resolved_remotely = matches!(
            policy,
            CompartmentPolicy::Proxy {
                proxy_hostnames: true,
                ..
            } | CompartmentPolicy::I2pSam { .. }
        );
        check_ssrf_hostname(host, self.ssrf_policy, resolved_remotely)?;
        if resolved_remotely {
            return Ok(vec![ValidatedHopTarget {
                endpoint: TargetEndpoint::HostPort {
                    host: host.to_owned(),
                    port: url.port,
                },
                pinned_ip: None,
            }]);
        }

        let family = match policy {
            CompartmentPolicy::VpnInterface { address_family, .. } => *address_family,
            _ => AddressFamilyPolicy::AutoFromInterface,
        };
        let family_code = match family {
            AddressFamilyPolicy::AutoFromInterface => 0_u8,
            AddressFamilyPolicy::Ipv4Only => 1_u8,
            AddressFamilyPolicy::Ipv6Only => 2_u8,
        };
        let cache_key = if self.dns_cache_ttl.is_zero() {
            None
        } else {
            Some(HttpDnsCacheKey {
                compartment_tag: compartment_identity_tag(policy),
                host: host.to_ascii_lowercase(),
                family_code,
            })
        };
        let ips = if let Some(ref key) = cache_key
            && let Some(cached) = self.dns_cache.lookup(key, Instant::now())
        {
            cached
        } else {
            let resolved = self.transport.dns().resolve(host, family).await?;
            if resolved.is_empty() {
                return Err(NetError::Dns(DnsError::NoRecords));
            }
            for &ip in &resolved {
                check_ssrf_ip(ip, self.ssrf_policy)?;
            }
            if let Some(key) = cache_key {
                self.dns_cache
                    .insert(key, resolved.clone(), self.dns_cache_ttl, Instant::now());
            }
            resolved
        };
        if ips.is_empty() {
            return Err(NetError::Dns(DnsError::NoRecords));
        }
        // Every answer must be acceptable: a mixed public/private record set is the classic
        // DNS-rebinding shape, so one restricted address poisons the whole hop.
        for &ip in &ips {
            check_ssrf_ip(ip, self.ssrf_policy)?;
        }
        Ok(ips
            .into_iter()
            .map(|ip| ValidatedHopTarget {
                endpoint: TargetEndpoint::SocketAddr(SocketAddr::new(ip, url.port)),
                pinned_ip: Some(ip),
            })
            .collect())
    }

    /// Dials the first reachable pre-validated destination. The transport is always handed the
    /// validated address itself, never the hostname, so nothing is resolved a second time.
    async fn dial_validated_target(
        &self,
        url: &ParsedHttpUrl,
        targets: &[ValidatedHopTarget],
    ) -> Result<(HttpPoolKey, Box<dyn TransportStream>), NetError> {
        let target_count = u64::try_from(targets.len()).unwrap_or(u64::MAX).max(1);
        let per_target_ms = if target_count <= 1 {
            self.timeout_ms
        } else {
            let divisor = target_count.saturating_add(1);
            self.timeout_ms
                .checked_div(divisor)
                .unwrap_or(self.timeout_ms)
                .max(25)
                .min(self.timeout_ms)
                .min(DEFAULT_PER_TARGET_CONNECT_TIMEOUT_MS)
        };
        let mut last_err = None;
        for target in targets {
            let attempt_fut = async {
                let tcp = self.transport.connect_tcp(target.endpoint.clone()).await?;
                let stream: Box<dyn TransportStream> = if url.is_https {
                    Box::new(RustlsTransportStream::connect(tcp, &self.tls, &url.host).await?)
                } else {
                    tcp
                };
                Ok::<Box<dyn TransportStream>, NetError>(stream)
            };
            let res = if targets.len() > 1 {
                match tokio::time::timeout(Duration::from_millis(per_target_ms), attempt_fut).await
                {
                    Ok(r) => r,
                    Err(_) => Err(NetError::TimedOut),
                }
            } else {
                attempt_fut.await
            };
            match res {
                Ok(stream) => return Ok((self.pool_key_for(url, target.pinned_ip), stream)),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            NetError::InvalidEndpoint(format!("no dialable address for '{}'", url.host))
        }))
    }
}

const fn is_retryable_pooled_error(err: &NetError) -> bool {
    matches!(err, NetError::ConnectionReset | NetError::BrokenPipe)
}

fn strip_sensitive_cross_origin_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("authorization")
            && !k.eq_ignore_ascii_case("proxy-authorization")
            && !k.eq_ignore_ascii_case("cookie")
    });
}

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn redact_url_for_error(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "[REDACTED_URL]".to_owned();
    };
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let auth_end = without_frag.find(['/', '?']).unwrap_or(without_frag.len());
    let authority = without_frag.get(..auth_end).unwrap_or("");
    let host_only = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if auth_end < without_frag.len() {
        format!("{scheme}://{host_only}/[REDACTED]")
    } else {
        format!("{scheme}://{host_only}")
    }
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, NetError> {
    let trimmed = raw.trim();
    let (is_https, rest) = if trimmed.len() >= 8
        && trimmed
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        (true, trimmed.get(8..).unwrap_or(""))
    } else if trimmed.len() >= 7
        && trimmed
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        (false, trimmed.get(7..).unwrap_or(""))
    } else {
        let safe = redact_url_for_error(raw);
        return Err(NetError::PolicyRejected(format!(
            "unsupported URL scheme in '{safe}' (only http/https permitted)"
        )));
    };

    let without_fragment = rest.split('#').next().unwrap_or(rest);
    let auth_end = without_fragment
        .find(['/', '?'])
        .unwrap_or(without_fragment.len());
    let authority = without_fragment.get(..auth_end).unwrap_or("");
    let tail = without_fragment.get(auth_end..).unwrap_or("");
    let raw_target = if tail.is_empty() {
        "/".to_owned()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_owned()
    };
    let path_and_query = validate_http_request_target(&raw_target)?;

    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((ui, hp)) => (Some(ui.to_owned()), hp),
        None => (None, authority),
    };
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = split_host_port(host_port, default_port).map_err(|e| {
        let safe = redact_url_for_error(raw);
        NetError::InvalidEndpoint(format!("invalid URL '{safe}': {e}"))
    })?;
    if host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        let safe = redact_url_for_error(raw);
        return Err(NetError::InvalidEndpoint(format!(
            "invalid host in URL '{safe}'"
        )));
    }

    Ok(ParsedHttpUrl {
        is_https,
        userinfo,
        host,
        port,
        path_and_query,
    })
}

/// Resolves a redirect `Location` against `base_url`, enforcing scheme downgrade and CRLF/space guards.
pub fn resolve_http_redirect_url(base_url: &str, location: &str) -> Result<String, NetError> {
    let base = parse_http_url(base_url)?;
    let next = resolve_redirect_url(&base, location)?;
    Ok(next.canonical_url_no_userinfo())
}

fn resolve_redirect_url(base: &ParsedHttpUrl, location: &str) -> Result<ParsedHttpUrl, NetError> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(NetError::InvalidEndpoint(
            "empty or invalid whitespace/control redirect Location".to_owned(),
        ));
    }
    if trimmed.contains("://") {
        let mut parsed = parse_http_url(trimmed)?;
        if base.is_https && !parsed.is_https {
            let safe = redact_url_for_error(trimmed);
            return Err(NetError::PolicyRejected(format!(
                "HTTPS to HTTP redirect downgrade blocked: '{safe}'"
            )));
        }
        if parsed.origin() != base.origin() {
            parsed.userinfo = None;
        }
        return Ok(parsed);
    }
    if let Some(scheme_rel) = trimmed.strip_prefix("//") {
        let scheme = if base.is_https { "https://" } else { "http://" };
        let mut parsed = parse_http_url(&format!("{scheme}{scheme_rel}"))?;
        if parsed.origin() != base.origin() {
            parsed.userinfo = None;
        }
        return Ok(parsed);
    }
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let raw_target = if without_fragment.starts_with('/') {
        without_fragment.to_owned()
    } else if without_fragment.starts_with('?') {
        let base_path = base.path_and_query.split('?').next().unwrap_or("/");
        format!("{base_path}{without_fragment}")
    } else {
        let base_path = base.path_and_query.split('?').next().unwrap_or("/");
        let dir = match base_path.rfind('/') {
            Some(idx) => base_path.get(..idx.saturating_add(1)).unwrap_or("/"),
            None => "/",
        };
        format!("{dir}{without_fragment}")
    };
    let path_and_query = validate_http_request_target(&raw_target)?;

    Ok(ParsedHttpUrl {
        is_https: base.is_https,
        userinfo: base.userinfo.clone(),
        host: base.host.clone(),
        port: base.port,
        path_and_query,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_sim::SimClock;

    #[test]
    fn chunked_decoder_is_linear_and_rejects_malformed_trailers() {
        // 1,500 chunks fed 1 byte at a time must complete cleanly in linear time.
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for idx in 0..1500_u32 {
            let chunk = format!("c{idx:04}");
            wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk.as_bytes());
            wire.extend_from_slice(b"\r\n");
            expected.extend_from_slice(chunk.as_bytes());
        }
        wire.extend_from_slice(b"0\r\nX-Trailer: ok\r\n\r\n");

        let mut dec = ChunkedDecoder::new(1024 * 1024);
        let mut done = false;
        for b in &wire {
            let res = dec.feed(std::slice::from_ref(b));
            assert!(res.is_ok(), "byte-by-byte feed failed: {res:?}");
            if let Ok((d, _)) = res {
                done = d;
            }
        }
        assert!(done);
        assert_eq!(dec.into_bytes(), expected);

        // Missing final CRLF after 0-chunk must NOT be marked done.
        let mut incomplete = ChunkedDecoder::new(1024);
        let res = incomplete.feed(b"1\r\na\r\n0\r\n");
        assert!(matches!(res, Ok((false, _))));

        // Missing CR in chunk size line must error.
        let mut bad_lf = ChunkedDecoder::new(1024);
        assert!(bad_lf.feed(b"1\na\r\n0\r\n\r\n").is_err());
    }

    #[tokio::test]
    async fn incremental_http_rejects_cl_te_smuggling_and_conflicting_cl() {
        struct FixedStream {
            data: Vec<u8>,
            pos: usize,
        }
        impl TransportStream for FixedStream {
            fn read<'a>(
                &'a mut self,
                buf: &'a mut [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move {
                    let rem = self.data.len().saturating_sub(self.pos);
                    let take = rem.min(buf.len());
                    if let (Some(dst), Some(src)) = (
                        buf.get_mut(..take),
                        self.data.get(self.pos..self.pos.saturating_add(take)),
                    ) {
                        dst.copy_from_slice(src);
                    }
                    self.pos = self.pos.saturating_add(take);
                    Ok(take)
                })
            }
            fn write<'a>(
                &'a mut self,
                buf: &'a [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move { Ok(buf.len()) })
            }
            fn flush(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }
            fn shutdown(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }
            fn local_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 1)))
            }
            fn peer_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 80)))
            }
        }

        let mut smuggle = FixedStream {
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec(),
            pos: 0,
        };
        assert!(
            read_http_response_incremental(&mut smuggle, MAX_HTTP_HEADER_BYTES, 1024, false)
                .await
                .is_err()
        );

        let mut conflict_cl = FixedStream {
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello"
                .to_vec(),
            pos: 0,
        };
        assert!(
            read_http_response_incremental(&mut conflict_cl, MAX_HTTP_HEADER_BYTES, 1024, false)
                .await
                .is_err()
        );
    }

    #[test]
    fn http_url_and_redirect_reject_crlf_space_fragment_and_downgrade() {
        assert!(parse_http_url("https://example.com/a b").is_err());
        assert!(parse_http_url("https://example.com/a\r\nEvil: 1").is_err());
        let ok = parse_http_url("https://example.com/path?x=1#frag");
        assert!(ok.is_ok());
        if let Ok(base) = ok {
            assert_eq!(base.path_and_query, "/path?x=1");
            assert!(resolve_redirect_url(&base, "http://example.com/down").is_err());
            assert!(resolve_redirect_url(&base, "/next path").is_err());
            assert!(resolve_redirect_url(&base, "/next\r\nInject: 1").is_err());
            let rel = resolve_redirect_url(&base, "/next?k=2#ignore");
            assert!(rel.is_ok());
            if let Ok(r) = rel {
                assert_eq!(r.path_and_query, "/next?k=2");
            }
        }

        // Verify pool keys isolate compartments & scopes strictly.
        let pool = HttpConnectionPool::default();
        let k1 = HttpPoolKey {
            compartment_tag: "comp-a".to_owned(),
            isolation_scope: "tracker-1".to_owned(),
            is_https: true,
            host: "a.example".to_owned(),
            port: 443,
            pinned_ip: None,
        };
        let k2 = HttpPoolKey {
            isolation_scope: "tracker-2".to_owned(),
            ..k1.clone()
        };
        struct ClearTestStream;
        impl TransportStream for ClearTestStream {
            fn read<'a>(
                &'a mut self,
                _buf: &'a mut [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async { Ok(0) })
            }
            fn write<'a>(
                &'a mut self,
                buf: &'a [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move { Ok(buf.len()) })
            }
            fn flush(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }
            fn shutdown(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }
            fn local_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 1)))
            }
            fn peer_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 80)))
            }
        }

        assert_ne!(k1, k2);
        let _ = pool.checkout(&k1);
        pool.checkin(k1.clone(), Box::new(ClearTestStream));
        assert_eq!(pool.idle_count(), 1);
        pool.clear();
        assert_eq!(pool.idle_count(), 0);
        assert!(pool.checkout(&k1).is_none());
        let _ = SimClock::new();
    }

    #[test]
    fn http_pool_checkout_discards_unbound_streams_before_returning_bound_one() {
        struct ToggleBindingStream {
            id: u16,
            bound: bool,
        }
        impl TransportStream for ToggleBindingStream {
            fn read<'a>(
                &'a mut self,
                _buf: &'a mut [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async { Ok(0) })
            }
            fn write<'a>(
                &'a mut self,
                buf: &'a [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move { Ok(buf.len()) })
            }
            fn flush(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }
            fn shutdown(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }
            fn local_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], self.id)))
            }
            fn peer_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 80)))
            }
            fn verify_binding(&self) -> Result<(), NetError> {
                if self.bound {
                    Ok(())
                } else {
                    Err(NetError::KillSwitchEngaged {
                        interface: "tun0".to_owned(),
                    })
                }
            }
        }

        let pool = HttpConnectionPool::default();
        let key = HttpPoolKey {
            compartment_tag: "vpn".to_owned(),
            isolation_scope: "tracker".to_owned(),
            is_https: true,
            host: "tracker.example".to_owned(),
            port: 443,
            pinned_ip: None,
        };
        pool.checkin(
            key.clone(),
            Box::new(ToggleBindingStream {
                id: 1001,
                bound: false,
            }),
        );
        pool.checkin(
            key.clone(),
            Box::new(ToggleBindingStream {
                id: 1002,
                bound: true,
            }),
        );
        assert_eq!(pool.idle_count(), 2);

        let checked_out = pool.checkout(&key);
        assert!(checked_out.is_some());
        if let Some(stream) = checked_out {
            assert_eq!(
                stream.local_addr().map(|a| a.port()),
                Ok(1002),
                "stale unbound pooled stream must be dropped so bound stream is returned"
            );
        }
        assert_eq!(pool.idle_count(), 0);
        assert!(pool.checkout(&key).is_none());

        pool.checkin(
            key.clone(),
            Box::new(ToggleBindingStream {
                id: 1003,
                bound: false,
            }),
        );
        assert!(pool.checkout(&key).is_none());
        assert_eq!(pool.idle_count(), 0);

        // Regression test: `verify_binding()` re-entering `pool.clear()` must not deadlock,
        // and stale-generation checkins captured before `clear()` must be dropped.
        struct ReentrantHttpClearStream {
            pool: std::sync::Arc<HttpConnectionPool>,
        }
        impl TransportStream for ReentrantHttpClearStream {
            fn read<'a>(
                &'a mut self,
                _buf: &'a mut [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async { Ok(0) })
            }
            fn write<'a>(
                &'a mut self,
                buf: &'a [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move { Ok(buf.len()) })
            }
            fn flush(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }
            fn shutdown(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }
            fn local_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 1004)))
            }
            fn peer_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 443)))
            }
            fn verify_binding(&self) -> Result<(), NetError> {
                self.pool.clear();
                Err(NetError::KillSwitchEngaged {
                    interface: "tun0".to_owned(),
                })
            }
        }

        let arc_pool = std::sync::Arc::new(HttpConnectionPool::default());
        let gen_before = arc_pool.generation();
        arc_pool.checkin_for_generation(
            key.clone(),
            Box::new(ReentrantHttpClearStream {
                pool: std::sync::Arc::clone(&arc_pool),
            }),
            gen_before,
        );
        assert!(arc_pool.checkout(&key).is_none());
        assert!(arc_pool.generation() > gen_before);
        arc_pool.checkin_for_generation(
            key.clone(),
            Box::new(ToggleBindingStream {
                id: 1005,
                bound: true,
            }),
            gen_before,
        );
        assert_eq!(arc_pool.idle_count(), 0);
        assert!(arc_pool.checkout(&key).is_none());
    }
}
