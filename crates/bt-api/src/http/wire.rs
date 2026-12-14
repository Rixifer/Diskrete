use std::collections::BTreeMap;
use std::time::Duration;

use serde::Serialize;

use super::HttpTimeouts;
use super::types::{MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES, ParsedHttpRequestHead};
use crate::ApiError;
use crate::error::{ControlError, ErrorEnvelope};
use crate::stream_io::StreamIo;

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Strictly parses an HTTP/1.x request head (`<= MAX_HTTP_HEADER_BYTES`) before `\r\n\r\n`,
/// rejecting request-line smuggling, malformed header names, `Transfer-Encoding`, and
/// duplicate critical headers (`Host`, `Content-Length`, `Content-Type`, `Origin`, etc.).
pub fn parse_http_request_head(head_bytes: &[u8]) -> Result<ParsedHttpRequestHead, ControlError> {
    if head_bytes.len() > MAX_HTTP_HEADER_BYTES {
        return Err(ControlError::PayloadTooLarge);
    }
    let head_str = core::str::from_utf8(head_bytes)
        .map_err(|_| ControlError::BadRequest("non-UTF8 HTTP request headers".to_owned()))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .filter(|l| !l.is_empty())
        .ok_or_else(|| ControlError::BadRequest("missing HTTP request line".to_owned()))?;
    if req_line.contains('\r') || req_line.contains('\n') || req_line.contains('\0') {
        return Err(ControlError::BadRequest(
            "control characters in HTTP request line".to_owned(),
        ));
    }
    let mut parts = req_line.split(' ');
    let method_raw = parts
        .next()
        .filter(|m| !m.is_empty() && m.bytes().all(is_http_tchar))
        .ok_or_else(|| ControlError::BadRequest("invalid HTTP method".to_owned()))?;
    let method = method_raw.to_ascii_uppercase();
    let raw_target = parts
        .next()
        .filter(|t| !t.is_empty() && !t.bytes().any(|b| b <= 0x20 || b == 0x7F))
        .ok_or_else(|| ControlError::BadRequest("invalid HTTP target".to_owned()))?
        .to_owned();
    let version = parts
        .next()
        .filter(|v| matches!(*v, "HTTP/1.1" | "HTTP/1.0"))
        .ok_or_else(|| ControlError::BadRequest("unsupported HTTP version".to_owned()))?;
    let _ = version;
    if parts.next().is_some() {
        return Err(ControlError::BadRequest(
            "unexpected trailing tokens in HTTP request line".to_owned(),
        ));
    }

    let mut headers = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            return Err(ControlError::BadRequest(
                "unexpected empty line inside HTTP header block".to_owned(),
            ));
        }
        if line.contains('\r') || line.contains('\n') || line.contains('\0') {
            return Err(ControlError::BadRequest(
                "control characters inside HTTP header".to_owned(),
            ));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(ControlError::BadRequest("malformed HTTP header".to_owned()));
        };
        if k.is_empty() || !k.bytes().all(is_http_tchar) {
            return Err(ControlError::BadRequest(
                "invalid HTTP header field name".to_owned(),
            ));
        }
        if v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
            return Err(ControlError::BadRequest(
                "invalid control character in HTTP header value".to_owned(),
            ));
        }
        let key_l = k.to_ascii_lowercase();
        let val_t = v.trim().to_owned();
        if key_l == "transfer-encoding" {
            return Err(ControlError::BadRequest(
                "Transfer-Encoding request framing unsupported; send Content-Length".to_owned(),
            ));
        }
        if headers.contains_key(&key_l) {
            if key_l == "host" {
                return Err(ControlError::Api(ApiError::HostOrOriginRejected));
            }
            if matches!(
                key_l.as_str(),
                "content-length"
                    | "content-type"
                    | "origin"
                    | "sec-fetch-site"
                    | "authorization"
                    | "cookie"
                    | "connection"
                    | "upgrade"
                    | "forwarded"
                    | "x-forwarded-for"
                    | "x-real-ip"
            ) {
                return Err(ControlError::BadRequest(format!(
                    "duplicate security-sensitive header '{key_l}'"
                )));
            }
        }
        if key_l == "content-length" {
            if val_t.is_empty() || !val_t.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ControlError::BadRequest(
                    "invalid Content-Length".to_owned(),
                ));
            }
            let parsed_len: usize = val_t
                .parse()
                .map_err(|_| ControlError::BadRequest("invalid Content-Length".to_owned()))?;
            if parsed_len > MAX_HTTP_BODY_BYTES {
                return Err(ControlError::PayloadTooLarge);
            }
            if content_length.is_some() {
                return Err(ControlError::BadRequest(
                    "duplicate Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(parsed_len);
        }
        headers.insert(key_l, val_t);
    }

    Ok(ParsedHttpRequestHead {
        method,
        raw_target,
        headers,
        content_length,
    })
}

pub(super) async fn read_next_http_head<S: StreamIo>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    timeouts: HttpTimeouts,
) -> Result<Option<ParsedHttpRequestHead>, ControlError> {
    let mut tmp = [0_u8; 8192];
    if buf.is_empty() {
        let first_n = match tokio::time::timeout(
            timeouts.keepalive_idle,
            stream.read_bytes(&mut tmp),
        )
        .await
        {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(ControlError::Internal(format!("HTTP read error: {e}"))),
            Err(_) => return Ok(None),
        };
        if first_n == 0 {
            return Ok(None);
        }
        if let Some(s) = tmp.get(..first_n) {
            buf.extend_from_slice(s);
        }
    }

    let header_end = match tokio::time::timeout(timeouts.header_read, async {
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                if pos > MAX_HTTP_HEADER_BYTES {
                    return Err(ControlError::PayloadTooLarge);
                }
                return Ok(pos);
            }
            if buf.len() > MAX_HTTP_HEADER_BYTES {
                return Err(ControlError::PayloadTooLarge);
            }
            let n = stream
                .read_bytes(&mut tmp)
                .await
                .map_err(|e| ControlError::Internal(format!("HTTP read error: {e}")))?;
            if n == 0 {
                if buf.is_empty() {
                    return Err(ControlError::BadRequest(
                        "empty HTTP request headers".to_owned(),
                    ));
                }
                return Err(ControlError::BadRequest(
                    "truncated HTTP request headers".to_owned(),
                ));
            }
            if let Some(s) = tmp.get(..n) {
                buf.extend_from_slice(s);
            }
        }
    })
    .await
    {
        Ok(res) => res?,
        Err(_) => {
            return Err(ControlError::BadRequest(
                "HTTP header read timed out".to_owned(),
            ));
        }
    };

    let head_bytes = buf.get(..header_end).unwrap_or(&[]);
    let parsed_head = parse_http_request_head(head_bytes)?;
    let body_start = header_end.saturating_add(4);
    buf.drain(..body_start);
    Ok(Some(parsed_head))
}

pub(super) async fn read_http_body<S: StreamIo>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    need: usize,
    body_timeout: Duration,
) -> Result<Vec<u8>, ControlError> {
    if need == 0 {
        return Ok(Vec::new());
    }
    let mut tmp = [0_u8; 8192];
    match tokio::time::timeout(body_timeout, async {
        while buf.len() < need {
            let n = stream
                .read_bytes(&mut tmp)
                .await
                .map_err(|e| ControlError::Internal(format!("HTTP body read error: {e}")))?;
            if n == 0 {
                return Err(ControlError::BadRequest(
                    "unexpected EOF reading HTTP request body".to_owned(),
                ));
            }
            if let Some(s) = tmp.get(..n) {
                buf.extend_from_slice(s);
            }
        }
        Ok::<(), ControlError>(())
    })
    .await
    {
        Ok(res) => res?,
        Err(_) => {
            return Err(ControlError::BadRequest(
                "HTTP body read timed out".to_owned(),
            ));
        }
    }
    Ok(buf.drain(..need).collect())
}

pub(super) fn parse_json_body<T: serde::de::DeserializeOwned>(
    body: &[u8],
) -> Result<T, ControlError> {
    serde_json::from_slice(body)
        .map_err(|e| ControlError::BadRequest(format!("invalid JSON body: {e}")))
}

pub(crate) async fn write_json_response<S: StreamIo, T: Serialize>(
    stream: &mut S,
    status: u16,
    body: &T,
    extra_headers: &[(&str, &str)],
    force_close: bool,
) -> Result<(), ControlError> {
    let json = serde_json::to_vec(body)
        .map_err(|e| ControlError::Internal(format!("JSON encode failed: {e}")))?;
    write_raw_response(
        stream,
        status,
        "application/json",
        &json,
        extra_headers,
        force_close,
    )
    .await
}

pub(crate) async fn write_text_response<S: StreamIo>(
    stream: &mut S,
    status: u16,
    body: &str,
    extra_headers: &[(&str, &str)],
    force_close: bool,
) -> Result<(), ControlError> {
    write_raw_response(
        stream,
        status,
        "text/plain; charset=utf-8",
        body.as_bytes(),
        extra_headers,
        force_close,
    )
    .await
}

async fn write_raw_response<S: StreamIo>(
    stream: &mut S,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
    force_close: bool,
) -> Result<(), ControlError> {
    let reason = http_reason(status);
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Length: {}\r\n",
        body.len()
    );
    if force_close {
        head.push_str("Connection: close\r\n");
    }
    for (k, v) in extra_headers {
        if !v.is_empty() {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str("\r\n");

    let mut wire = head.into_bytes();
    wire.extend_from_slice(body);
    stream
        .write_all_bytes(&wire)
        .await
        .map_err(|e| ControlError::Internal(format!("HTTP write error: {e}")))?;
    stream
        .flush_stream()
        .await
        .map_err(|e| ControlError::Internal(format!("HTTP flush error: {e}")))?;
    Ok(())
}

pub(super) async fn write_error_response<S: StreamIo>(
    stream: &mut S,
    err: &ControlError,
    force_close: bool,
) -> Result<(), ControlError> {
    if matches!(err, ControlError::Api(ApiError::RangeNotSatisfiable)) {
        return write_416_response(stream, 0).await;
    }
    let (status, _) = err.http_status_and_code();
    let env = ErrorEnvelope::from(err);
    write_json_response(stream, status, &env, &[], force_close).await
}

pub(super) async fn write_416_response<S: StreamIo>(
    stream: &mut S,
    total_len: u64,
) -> Result<(), ControlError> {
    let body = serde_json::to_vec(&ErrorEnvelope::from(&ControlError::Api(
        ApiError::RangeNotSatisfiable,
    )))
    .unwrap_or_default();
    let head = format!(
        "HTTP/1.1 416 Range Not Satisfiable\r\n\
         Accept-Ranges: bytes\r\n\
         Content-Range: bytes */{total_len}\r\n\
         Content-Type: application/json\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    let mut wire = head.into_bytes();
    wire.extend_from_slice(&body);
    stream
        .write_all_bytes(&wire)
        .await
        .map_err(|e| ControlError::Internal(format!("416 write error: {e}")))?;
    let _ = stream.flush_stream().await;
    Ok(())
}

const fn http_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Internal Server Error",
    }
}

pub(super) fn split_target(raw: &str) -> (&str, &str) {
    match raw.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw, ""),
    }
}

pub(crate) fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.insert(percent_decode(k), percent_decode(v));
    }
    out
}

pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'+' {
            out.push(b' ');
            i = i.saturating_add(1);
        } else if b == b'%'
            && let (Some(&hi), Some(&lo)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            )
            && let (Some(h), Some(l)) = (from_hex(hi), from_hex(lo))
        {
            out.push((h << 4) | l);
            i = i.saturating_add(3);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

const fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

pub(super) fn extract_bearer_token(auth_hdr: Option<&str>) -> Option<&str> {
    let val = auth_hdr?.trim();
    let (scheme, token) = val.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

fn extract_cookie_named<'a>(cookie_hdr: Option<&'a str>, name: &str) -> Option<&'a str> {
    let raw = cookie_hdr?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim() == name
        {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

pub(super) fn extract_session_cookie(cookie_hdr: Option<&str>) -> Option<&str> {
    extract_cookie_named(cookie_hdr, "bt_session")
}

pub(super) fn extract_qbt_sid_cookie(cookie_hdr: Option<&str>) -> Option<&str> {
    extract_cookie_named(cookie_hdr, "SID")
}

pub(super) fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CaptureStream(Vec<u8>);

    impl StreamIo for CaptureStream {
        fn read_bytes<'a>(
            &'a mut self,
            _buf: &'a mut [u8],
        ) -> crate::stream_io::BoxIoFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }

        fn write_all_bytes<'a>(
            &'a mut self,
            buf: &'a [u8],
        ) -> crate::stream_io::BoxIoFuture<'a, ()> {
            self.0.extend_from_slice(buf);
            Box::pin(async { Ok(()) })
        }

        fn flush_stream(&mut self) -> crate::stream_io::BoxIoFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }

        fn shutdown_stream(&mut self) -> crate::stream_io::BoxIoFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn http_reason_maps_415_and_standard_status_codes() {
        assert_eq!(http_reason(204), "No Content");
        assert_eq!(http_reason(405), "Method Not Allowed");
        assert_eq!(http_reason(413), "Payload Too Large");
        assert_eq!(http_reason(415), "Unsupported Media Type");
        assert_eq!(http_reason(416), "Range Not Satisfiable");
        assert_eq!(http_reason(422), "Unprocessable Content");
        assert_eq!(http_reason(429), "Too Many Requests");
        assert_eq!(http_reason(500), "Internal Server Error");
        assert_eq!(http_reason(502), "Bad Gateway");
        assert_eq!(http_reason(503), "Service Unavailable");
        assert_eq!(http_reason(507), "Insufficient Storage");
    }

    #[tokio::test]
    async fn write_json_response_emits_415_unsupported_media_type_status_line() {
        let mut s = CaptureStream(Vec::new());
        let body = serde_json::json!({ "code": "unsupported_media_type" });
        let res = write_json_response(&mut s, 415, &body, &[], false).await;
        assert!(res.is_ok());
        let wire = String::from_utf8_lossy(&s.0);
        assert!(
            wire.starts_with("HTTP/1.1 415 Unsupported Media Type\r\n"),
            "unexpected status line: {wire}"
        );
    }
}
