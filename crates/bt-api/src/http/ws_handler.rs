use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bt_metainfo::TorrentId;
use tokio::sync::watch;

use super::ApiRuntime;
use super::types::{
    ConnectionAction, ParsedHttpRequest, ParsedHttpRequestHead, WS_RESYNC_COOLDOWN_MS,
};
use super::wire::write_416_response;
use crate::error::ControlError;
use crate::range::{parse_http_range_header, resolve_stream_target, stream_next_range_chunk};
use crate::stream_io::StreamIo;
use crate::ws::{WsOpcode, compute_websocket_accept, encode_ws_frame, try_decode_ws_frame};
use crate::{ApiError, RbacScope};

/// Returns a strict, non-executable MIME type for a streamed torrent file path.
///
/// Only explicit audio/video container extensions are mapped; everything else stays
/// `application/octet-stream` so browsers never interpret streamed bytes as active content.
#[must_use]
pub fn stream_content_type_for_path(rel_path: &str) -> &'static str {
    let clean = rel_path.trim();
    let ext = Path::new(clean)
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("mp4" | "m4v") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mkv") => "video/x-matroska",
        Some("ogv") => "video/ogg",
        Some("mov") => "video/quicktime",
        Some("mp3") => "audio/mpeg",
        Some("ogg" | "oga" | "opus") => "audio/ogg",
        Some("flac") => "audio/flac",
        Some("wav") => "audio/wav",
        Some("m4a" | "aac") => "audio/mp4",
        _ => "application/octet-stream",
    }
}

fn token_ttl_remaining_dur(runtime: &ApiRuntime, auth_token_id: Option<&str>) -> Option<Duration> {
    let exp_ms = runtime.auth.token_expires_at_ms(auth_token_id)?;
    let now_ms = runtime.clock.now_ms();
    Some(Duration::from_millis(exp_ms.saturating_sub(now_ms)))
}

async fn write_all_and_flush_bounded<S: StreamIo>(
    stream: &mut S,
    bytes: &[u8],
    timeout: Duration,
    auth_token_id: Option<&str>,
    rev_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut watch::Receiver<bool>,
    runtime: &ApiRuntime,
) -> bool {
    if *shutdown_rx.borrow() || !runtime.auth.is_token_active(auth_token_id) {
        return false;
    }
    let ttl_rem = token_ttl_remaining_dur(runtime, auth_token_id);
    if ttl_rem.is_some_and(|d| d.is_zero()) {
        return false;
    }
    let io_fut = async {
        stream.write_all_bytes(bytes).await?;
        stream.flush_stream().await
    };
    tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            let _ = changed;
            false
        }
        _ = async {
            loop {
                if !runtime.auth.is_token_active(auth_token_id) {
                    break;
                }
                if rev_rx.changed().await.is_err() {
                    break;
                }
            }
        }, if auth_token_id.is_some() => false,
        () = async {
            if let Some(d) = ttl_rem {
                tokio::time::sleep(d).await;
            } else {
                core::future::pending::<()>().await;
            }
        }, if ttl_rem.is_some() => false,
        () = tokio::time::sleep(timeout) => false,
        res = io_fut => res.is_ok(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_stream_range<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    tid: TorrentId,
    file_idx: Option<usize>,
    conn_id: u64,
    auth_scope: RbacScope,
    auth_token_id: Option<&str>,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let snap = runtime
        .session
        .torrent_status(tid)
        .await
        .ok_or(ControlError::Api(ApiError::Core(
            bt_core::CoreError::UnknownTorrent(tid),
        )))?;
    if snap.quarantine_reason.is_some() && auth_scope != RbacScope::Admin {
        return Err(ControlError::Api(ApiError::ForbiddenScope {
            required: RbacScope::Admin,
        }));
    }

    let info = runtime
        .session
        .torrent_stream_info(tid)
        .await
        .ok_or(ControlError::Api(ApiError::Core(
            bt_core::CoreError::UnknownTorrent(tid),
        )))?;

    let range_hdr = req.headers.get("range").map(String::as_str);
    let owner_scope = auth_token_id.unwrap_or("local-ipc");
    let stream_key = match req.headers.get("x-stream-id").map(String::as_str) {
        Some(raw_sid) => {
            let trimmed = raw_sid.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F)
            {
                return Err(ControlError::BadRequest(
                    "invalid X-Stream-Id header".to_owned(),
                ));
            }
            format!("owner:{owner_scope}:sid:{trimmed}")
        }
        None => format!("owner:{owner_scope}:conn:{conn_id}"),
    };

    // Validate Range BEFORE registering the seek so invalid ranges never cancel active streams.
    let now_ms = runtime.clock.now_ms();
    let resolved = match resolve_stream_target(&info, file_idx, range_hdr, now_ms) {
        Ok(ok) => ok,
        Err(ControlError::Api(ApiError::RangeNotSatisfiable)) => {
            let target_len = match file_idx {
                Some(idx) => info
                    .files
                    .iter()
                    .find(|f| !f.is_pad && f.file_index == idx)
                    .map_or(0, |f| f.length),
                None => info
                    .files
                    .iter()
                    .find(|f| !f.is_pad && f.length > 0)
                    .map_or(0, |f| f.length),
            };
            write_416_response(stream, target_len).await?;
            return Ok(ConnectionAction::KeepAlive);
        }
        Err(e) => return Err(e),
    };
    let mut handle = runtime.streams.register_seek(tid, stream_key);
    let file_base_offset = resolved.file_base_offset;
    let spec = resolved.spec;
    let start_piece = resolved.start_piece;
    let keep_end_excl = resolved.keep_end_excl;
    let deadlines = resolved.deadlines;

    if !deadlines.is_empty() {
        let _ = runtime
            .session
            .seek_stream_window(tid, start_piece, keep_end_excl, deadlines)
            .await;
    }

    let target_file_rel = match file_idx {
        Some(idx) => info
            .files
            .iter()
            .find(|f| !f.is_pad && f.file_index == idx)
            .map(|f| f.rel_path.as_str())
            .unwrap_or(""),
        None => info
            .files
            .iter()
            .find(|f| !f.is_pad && f.length > 0)
            .map(|f| f.rel_path.as_str())
            .unwrap_or(""),
    };
    let mime_type = stream_content_type_for_path(target_file_rel);
    let content_len = spec.content_length();
    let (status_line, content_range_hdr) = if spec.is_partial {
        (
            "HTTP/1.1 206 Partial Content\r\n",
            Some(spec.content_range_header()),
        )
    } else {
        ("HTTP/1.1 200 OK\r\n", None)
    };

    let mut head = String::from(status_line);
    head.push_str("Accept-Ranges: bytes\r\n");
    head.push_str(&format!("Content-Type: {mime_type}\r\n"));
    head.push_str("X-Content-Type-Options: nosniff\r\n");
    head.push_str("Cache-Control: no-store\r\n");
    if let Some(cr) = content_range_hdr {
        head.push_str(&format!("Content-Range: {cr}\r\n"));
    }
    head.push_str(&format!("Content-Length: {content_len}\r\n\r\n"));

    let write_timeout = runtime.http_timeouts.read().stream_write;
    let mut rev_rx = runtime.auth.subscribe_revocations();
    let mut shutdown_rx = runtime.shutdown_tx.subscribe();
    if !write_all_and_flush_bounded(
        stream,
        head.as_bytes(),
        write_timeout,
        auth_token_id,
        &mut rev_rx,
        &mut shutdown_rx,
        runtime,
    )
    .await
    {
        return Ok(ConnectionAction::Close);
    }

    let mut abs_pos = file_base_offset.saturating_add(spec.start);
    let mut remaining = content_len;
    while remaining > 0 {
        if !runtime.auth.is_token_active(auth_token_id) || *shutdown_rx.borrow() {
            return Ok(ConnectionAction::Close);
        }
        let ttl_rem = token_ttl_remaining_dur(runtime, auth_token_id);
        if ttl_rem.is_some_and(|d| d.is_zero()) {
            return Ok(ConnectionAction::Close);
        }
        let chunk_res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                return Ok(ConnectionAction::Close);
            }
            _ = async {
                loop {
                    if !runtime.auth.is_token_active(auth_token_id) {
                        break;
                    }
                    if rev_rx.changed().await.is_err() {
                        break;
                    }
                }
            }, if auth_token_id.is_some() => {
                return Ok(ConnectionAction::Close);
            }
            () = async {
                if let Some(d) = ttl_rem {
                    tokio::time::sleep(d).await;
                } else {
                    core::future::pending::<()>().await;
                }
            }, if ttl_rem.is_some() => {
                return Ok(ConnectionAction::Close);
            }
            res = stream_next_range_chunk(
                &runtime.session,
                tid,
                &info,
                abs_pos,
                remaining,
                &mut handle,
            ) => res,
        };
        let Ok(Some(chunk)) = chunk_res else {
            // Post-header stream/seek/removal/revocation errors MUST close cleanly without
            // returning `Err` to `serve_http_connection` (preventing JSON body splicing).
            return Ok(ConnectionAction::Close);
        };
        if chunk.is_empty() {
            break;
        }
        if !write_all_and_flush_bounded(
            stream,
            &chunk,
            write_timeout,
            auth_token_id,
            &mut rev_rx,
            &mut shutdown_rx,
            runtime,
        )
        .await
        {
            return Ok(ConnectionAction::Close);
        }
        let chunk_u64 = u64::try_from(chunk.len()).unwrap_or(0);
        abs_pos = abs_pos.saturating_add(chunk_u64);
        remaining = remaining.saturating_sub(chunk_u64);
    }

    Ok(ConnectionAction::KeepAlive)
}

#[allow(clippy::too_many_arguments)]
async fn send_ws_sync_packets_bounded<S: StreamIo>(
    stream: &mut S,
    since_rid: u64,
    last_sent_rid: &mut u64,
    write_timeout: Duration,
    auth_token_id: Option<&str>,
    rev_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut watch::Receiver<bool>,
    runtime: &ApiRuntime,
) -> bool {
    let packets = runtime.snapshots.build_sync_packets(since_rid);
    for pkt in packets {
        let Ok(json) = serde_json::to_vec(&pkt) else {
            let close_pkt = encode_ws_frame(WsOpcode::Close, &1011_u16.to_be_bytes(), None);
            let _ = write_all_and_flush_bounded(
                stream,
                &close_pkt,
                write_timeout,
                auth_token_id,
                rev_rx,
                shutdown_rx,
                runtime,
            )
            .await;
            return false;
        };
        if json.len() > crate::ws::MAX_WS_FRAME_BYTES {
            let close_pkt = encode_ws_frame(WsOpcode::Close, &1011_u16.to_be_bytes(), None);
            let _ = write_all_and_flush_bounded(
                stream,
                &close_pkt,
                write_timeout,
                auth_token_id,
                rev_rx,
                shutdown_rx,
                runtime,
            )
            .await;
            return false;
        }
        let frame = encode_ws_frame(WsOpcode::Text, &json, None);
        if !write_all_and_flush_bounded(
            stream,
            &frame,
            write_timeout,
            auth_token_id,
            rev_rx,
            shutdown_rx,
            runtime,
        )
        .await
        {
            return false;
        }
        *last_sent_rid = pkt.frame.rid;
    }
    true
}

/// Payload of the server's WebSocket keepalive Ping (control frames carry at most 125 bytes).
const WS_KEEPALIVE_PING_PAYLOAD: &[u8] = b"diskrete-keepalive";

/// WebSocket liveness clock, driven only by what the *client* sends.
///
/// Half an idle timeout after the last client frame the server sends one Ping; the connection
/// is closed only if a full idle timeout passes without a Pong or any other client frame. A
/// client that merely has nothing to say (and answers Pings, as every browser does) therefore
/// stays connected indefinitely, while a dead peer is still reaped after `ws_idle`.
struct WsLiveness {
    idle: Duration,
    ping_deadline: tokio::time::Instant,
    idle_deadline: tokio::time::Instant,
    /// A Ping was sent since the last client activity; at most one is outstanding at a time.
    ping_outstanding: bool,
}

impl WsLiveness {
    fn new(idle: Duration) -> Self {
        let mut liveness = Self {
            idle,
            ping_deadline: tokio::time::Instant::now(),
            idle_deadline: tokio::time::Instant::now(),
            ping_outstanding: false,
        };
        liveness.on_client_activity();
        liveness
    }

    fn on_client_activity(&mut self) {
        let now = tokio::time::Instant::now();
        let half = self.idle.checked_div(2).unwrap_or(self.idle);
        self.ping_deadline = now.checked_add(half).unwrap_or(now);
        self.idle_deadline = now.checked_add(self.idle).unwrap_or(now);
        self.ping_outstanding = false;
    }
}

pub(super) async fn handle_ws_upgrade<S: StreamIo>(
    stream: &mut S,
    read_buf: &mut Vec<u8>,
    req: &ParsedHttpRequestHead,
    query: &BTreeMap<String, String>,
    auth_token_id: Option<&str>,
    runtime: &Arc<ApiRuntime>,
) -> Result<(), ControlError> {
    let ws_key = req
        .headers
        .get("sec-websocket-key")
        .map(String::as_str)
        .filter(|k| !k.trim().is_empty())
        .ok_or_else(|| ControlError::BadRequest("missing Sec-WebSocket-Key".to_owned()))?;
    let accept = compute_websocket_accept(ws_key);

    let handshake_resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream
        .write_all_bytes(handshake_resp.as_bytes())
        .await
        .map_err(|e| ControlError::Internal(format!("WS handshake write failed: {e}")))?;
    let _ = stream.flush_stream().await;

    // `101 Switching Protocols` is now on the wire: any subsequent error MUST NOT return `Err`
    // (which would emit an HTTP JSON error body onto the upgraded WebSocket stream).
    let timeouts = *runtime.http_timeouts.read();
    let initial_since_rid = query
        .get("since_rid")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let _ = runtime
        .snapshots
        .refresh_from_session(&runtime.session)
        .await;

    let mut rid_rx = runtime.snapshots.subscribe_rid();
    let mut rev_rx = runtime.auth.subscribe_revocations();
    let mut shutdown_rx = runtime.shutdown_tx.subscribe();
    let mut last_sent_rid = 0_u64;

    if !send_ws_sync_packets_bounded(
        stream,
        initial_since_rid,
        &mut last_sent_rid,
        timeouts.stream_write,
        auth_token_id,
        &mut rev_rx,
        &mut shutdown_rx,
        runtime,
    )
    .await
    {
        return Ok(());
    }

    let mut tmp = [0_u8; 4096];
    let mut last_full_resync_ms: Option<u64> = runtime
        .snapshots
        .is_full_update_needed(initial_since_rid)
        .then(|| runtime.clock.now_ms());
    let mut resync_violations: u8 = 0;
    let mut liveness = WsLiveness::new(timeouts.ws_idle);

    loop {
        if !runtime.auth.is_token_active(auth_token_id) {
            let _ = write_all_and_flush_bounded(
                stream,
                &encode_ws_frame(WsOpcode::Close, &1008_u16.to_be_bytes(), None),
                timeouts.stream_write,
                auth_token_id,
                &mut rev_rx,
                &mut shutdown_rx,
                runtime,
            )
            .await;
            return Ok(());
        }

        let mut decode_err = false;
        loop {
            match try_decode_ws_frame(read_buf, true) {
                Ok(Some((frame, consumed))) => {
                    read_buf.drain(..consumed);
                    liveness.on_client_activity();
                    match frame.opcode {
                        WsOpcode::Close => {
                            let close_pkt = encode_ws_frame(WsOpcode::Close, &[], None);
                            let _ = tokio::time::timeout(
                                timeouts.stream_write,
                                stream.write_all_bytes(&close_pkt),
                            )
                            .await;
                            let _ =
                                tokio::time::timeout(timeouts.stream_write, stream.flush_stream())
                                    .await;
                            return Ok(());
                        }
                        WsOpcode::Ping => {
                            let pong = encode_ws_frame(WsOpcode::Pong, &frame.payload, None);
                            if !write_all_and_flush_bounded(
                                stream,
                                &pong,
                                timeouts.stream_write,
                                auth_token_id,
                                &mut rev_rx,
                                &mut shutdown_rx,
                                runtime,
                            )
                            .await
                            {
                                return Ok(());
                            }
                        }
                        WsOpcode::Text => {
                            if let Ok(text) = core::str::from_utf8(&frame.payload)
                                && let Ok(val) = serde_json::from_str::<serde_json::Value>(text)
                                && let Some(req_rid) =
                                    val.get("since_rid").and_then(serde_json::Value::as_u64)
                            {
                                let needs_full = runtime.snapshots.is_full_update_needed(req_rid);
                                if needs_full {
                                    let now_ms = runtime.clock.now_ms();
                                    if let Some(prev_ms) = last_full_resync_ms
                                        && now_ms.saturating_sub(prev_ms) < WS_RESYNC_COOLDOWN_MS
                                    {
                                        resync_violations = resync_violations.saturating_add(1);
                                        if resync_violations >= 3 {
                                            let close_pkt = encode_ws_frame(
                                                WsOpcode::Close,
                                                &1008_u16.to_be_bytes(),
                                                None,
                                            );
                                            let _ = tokio::time::timeout(
                                                timeouts.stream_write,
                                                stream.write_all_bytes(&close_pkt),
                                            )
                                            .await;
                                            let _ = tokio::time::timeout(
                                                timeouts.stream_write,
                                                stream.flush_stream(),
                                            )
                                            .await;
                                            return Ok(());
                                        }
                                        continue;
                                    }
                                    last_full_resync_ms = Some(now_ms);
                                    resync_violations = 0;
                                }
                                if !send_ws_sync_packets_bounded(
                                    stream,
                                    req_rid,
                                    &mut last_sent_rid,
                                    timeouts.stream_write,
                                    auth_token_id,
                                    &mut rev_rx,
                                    &mut shutdown_rx,
                                    runtime,
                                )
                                .await
                                {
                                    return Ok(());
                                }
                            }
                        }
                        WsOpcode::Binary | WsOpcode::Pong | WsOpcode::Continuation => {}
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    // RFC 6455: once `101 Switching Protocols` is sent, send a binary Close frame
                    // (1002 Protocol Error / 1009 Message Too Big) rather than an HTTP envelope.
                    let close_code: u16 = if matches!(err, ControlError::PayloadTooLarge) {
                        1009
                    } else {
                        1002
                    };
                    let close_pkt =
                        encode_ws_frame(WsOpcode::Close, &close_code.to_be_bytes(), None);
                    let _ = tokio::time::timeout(
                        timeouts.stream_write,
                        stream.write_all_bytes(&close_pkt),
                    )
                    .await;
                    let _ =
                        tokio::time::timeout(timeouts.stream_write, stream.flush_stream()).await;
                    decode_err = true;
                    break;
                }
            }
        }
        if decode_err {
            return Ok(());
        }

        let ttl_rem = token_ttl_remaining_dur(runtime, auth_token_id);
        if ttl_rem.is_some_and(|d| d.is_zero()) {
            let _ = tokio::time::timeout(
                timeouts.stream_write,
                stream.write_all_bytes(&encode_ws_frame(
                    WsOpcode::Close,
                    &1008_u16.to_be_bytes(),
                    None,
                )),
            )
            .await;
            return Ok(());
        }

        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    let _ = tokio::time::timeout(
                        timeouts.stream_write,
                        stream.write_all_bytes(&encode_ws_frame(WsOpcode::Close, &[], None)),
                    )
                    .await;
                    break;
                }
            }
            _ = rev_rx.changed(), if auth_token_id.is_some() => {
                if !runtime.auth.is_token_active(auth_token_id) {
                    let _ = tokio::time::timeout(
                        timeouts.stream_write,
                        stream.write_all_bytes(&encode_ws_frame(WsOpcode::Close, &1008_u16.to_be_bytes(), None)),
                    )
                    .await;
                    let _ = tokio::time::timeout(timeouts.stream_write, stream.flush_stream()).await;
                    break;
                }
            }
            () = async {
                if let Some(d) = ttl_rem {
                    tokio::time::sleep(d).await;
                } else {
                    core::future::pending::<()>().await;
                }
            }, if ttl_rem.is_some() => {
                let _ = tokio::time::timeout(
                    timeouts.stream_write,
                    stream.write_all_bytes(&encode_ws_frame(WsOpcode::Close, &1008_u16.to_be_bytes(), None)),
                )
                .await;
                let _ = tokio::time::timeout(timeouts.stream_write, stream.flush_stream()).await;
                break;
            }
            () = tokio::time::sleep_until(liveness.ping_deadline), if !liveness.ping_outstanding => {
                // Liveness probe: a quiet but healthy client (browsers never ping on their
                // own) answers with a Pong, which counts as client activity below.
                let ping = encode_ws_frame(WsOpcode::Ping, WS_KEEPALIVE_PING_PAYLOAD, None);
                if !write_all_and_flush_bounded(
                    stream,
                    &ping,
                    timeouts.stream_write,
                    auth_token_id,
                    &mut rev_rx,
                    &mut shutdown_rx,
                    runtime,
                )
                .await
                {
                    break;
                }
                liveness.ping_outstanding = true;
            }
            () = tokio::time::sleep_until(liveness.idle_deadline) => {
                let _ = tokio::time::timeout(
                    timeouts.stream_write,
                    stream.write_all_bytes(&encode_ws_frame(WsOpcode::Close, &1000_u16.to_be_bytes(), None)),
                )
                .await;
                let _ = tokio::time::timeout(timeouts.stream_write, stream.flush_stream()).await;
                break;
            }
            res = rid_rx.changed() => {
                if res.is_err() {
                    break;
                }
                if !runtime.auth.is_token_active(auth_token_id) {
                    let _ = tokio::time::timeout(
                        timeouts.stream_write,
                        stream.write_all_bytes(&encode_ws_frame(WsOpcode::Close, &1008_u16.to_be_bytes(), None)),
                    )
                    .await;
                    let _ = tokio::time::timeout(timeouts.stream_write, stream.flush_stream()).await;
                    break;
                }
                let latest = *rid_rx.borrow();
                // Outbound traffic does not count as liveness: only client frames (including
                // the Pong to a keepalive Ping) keep the connection open.
                if latest > last_sent_rid
                    && !send_ws_sync_packets_bounded(
                        stream,
                        last_sent_rid,
                        &mut last_sent_rid,
                        timeouts.stream_write,
                        auth_token_id,
                        &mut rev_rx,
                        &mut shutdown_rx,
                        runtime,
                    )
                    .await
                {
                    break;
                }
            }
            read_res = stream.read_bytes(&mut tmp) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if read_buf.len().saturating_add(n) > crate::ws::MAX_WS_FRAME_BYTES.saturating_mul(2) {
                            break;
                        }
                        if let Some(s) = tmp.get(..n) {
                            read_buf.extend_from_slice(s);
                        }
                        liveness.on_client_activity();
                    }
                }
            }
        }
    }
    Ok(())
}

/// Keeps `parse_http_range_header` reachable from server modules cleanly.
#[allow(dead_code)]
const _: fn(Option<&str>, u64) -> Result<crate::range::ByteRangeSpec, ControlError> =
    parse_http_range_header;
