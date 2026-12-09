//! Authenticated permit-free RFC 9110 HTTP `Range` streaming endpoint &
//! instant seek cancellation coordinator (`bt-api`).

use std::collections::HashMap;
use std::sync::Arc;

use bt_core::{SessionHandle, SwarmEvent, TorrentStreamInfo};
use bt_disk::{BLOCK_SIZE, BlockRef};
use bt_metainfo::TorrentId;
use parking_lot::Mutex;
use tokio::sync::watch;

use crate::ApiError;
use crate::error::ControlError;

/// Default lookahead piece count scheduled with streaming deadlines during playback/seek.
pub const DEFAULT_STREAM_LOOKAHEAD_PIECES: u32 = 8;

/// Resolved RFC 9110 byte range within a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRangeSpec {
    /// Start byte offset (inclusive).
    pub start: u64,
    /// End byte offset (inclusive).
    pub end_incl: u64,
    /// Total length of the file being served.
    pub total_len: u64,
    /// True if client sent an explicit `Range` header (`206`), false if full `200`.
    pub is_partial: bool,
}

impl ByteRangeSpec {
    /// Exact number of bytes to transmit for this response.
    #[must_use]
    pub const fn content_length(self) -> u64 {
        if self.total_len == 0 || self.start > self.end_incl {
            0
        } else {
            self.end_incl.saturating_sub(self.start).saturating_add(1)
        }
    }

    /// Formats the RFC 9110 `Content-Range` response header value (`bytes start-end/total`).
    #[must_use]
    pub fn content_range_header(self) -> String {
        format!("bytes {}-{}/{}", self.start, self.end_incl, self.total_len)
    }
}

/// Parses an optional RFC 9110 HTTP `Range` header against `total_len`.
///
/// Supports:
/// - Single closed range `bytes=start-end` (clamping `end >= total_len` to `total_len - 1`)
/// - Open-ended range `bytes=start-`
/// - Suffix range `bytes=-suffix_len`
/// - Rejects zero-length files with `Range`, `start >= total_len`, `start > end`, `-0`,
///   invalid unit != `bytes`, or malformed/multi-range headers with `ApiError::RangeNotSatisfiable` (`416`).
pub fn parse_http_range_header(
    range_header: Option<&str>,
    total_len: u64,
) -> Result<ByteRangeSpec, ControlError> {
    let Some(raw) = range_header else {
        if total_len == 0 {
            return Ok(ByteRangeSpec {
                start: 0,
                end_incl: 0,
                total_len: 0,
                is_partial: false,
            });
        }
        return Ok(ByteRangeSpec {
            start: 0,
            end_incl: total_len.saturating_sub(1),
            total_len,
            is_partial: false,
        });
    };

    if total_len == 0 {
        return Err(ControlError::Api(ApiError::RangeNotSatisfiable));
    }

    let trimmed = raw.trim();
    let Some((unit, spec)) = trimmed.split_once('=') else {
        return Err(ControlError::Api(ApiError::RangeNotSatisfiable));
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return Err(ControlError::Api(ApiError::RangeNotSatisfiable));
    }
    let spec_clean = spec.trim();
    // Single-range policy: reject empty or multi-range comma specs cleanly with 416.
    if spec_clean.is_empty() || spec_clean.contains(',') {
        return Err(ControlError::Api(ApiError::RangeNotSatisfiable));
    }
    let Some((start_str, end_str)) = spec_clean.split_once('-') else {
        return Err(ControlError::Api(ApiError::RangeNotSatisfiable));
    };
    let start_s = start_str.trim();
    let end_s = end_str.trim();

    if start_s.is_empty() {
        // Suffix byte range: `bytes=-N`
        if end_s.is_empty() {
            return Err(ControlError::Api(ApiError::RangeNotSatisfiable));
        }
        let suffix: u64 = end_s
            .parse()
            .map_err(|_| ControlError::Api(ApiError::RangeNotSatisfiable))?;
        if suffix == 0 {
            return Err(ControlError::Api(ApiError::RangeNotSatisfiable));
        }
        let start = total_len.saturating_sub(suffix);
        return Ok(ByteRangeSpec {
            start,
            end_incl: total_len.saturating_sub(1),
            total_len,
            is_partial: true,
        });
    }

    let start: u64 = start_s
        .parse()
        .map_err(|_| ControlError::Api(ApiError::RangeNotSatisfiable))?;
    if start >= total_len {
        return Err(ControlError::Api(ApiError::RangeNotSatisfiable));
    }

    let end_incl = if end_s.is_empty() {
        total_len.saturating_sub(1)
    } else {
        let parsed_end: u64 = end_s
            .parse()
            .map_err(|_| ControlError::Api(ApiError::RangeNotSatisfiable))?;
        if parsed_end < start {
            return Err(ControlError::Api(ApiError::RangeNotSatisfiable));
        }
        parsed_end.min(total_len.saturating_sub(1))
    };

    Ok(ByteRangeSpec {
        start,
        end_incl,
        total_len,
        is_partial: true,
    })
}

/// Active stream handle cancelling the previous reader on the same stream key on seek/drop.
pub struct ActiveStreamHandle {
    coordinator: Arc<StreamCoordinator>,
    key: (TorrentId, String),
    generation: u64,
    cancel_rx: watch::Receiver<bool>,
}

impl ActiveStreamHandle {
    /// Returns `true` if superseded by a newer seek request or server shutdown.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.cancel_rx.borrow()
    }

    /// Completes when this stream request has been superseded/cancelled.
    pub async fn cancelled(&mut self) {
        if *self.cancel_rx.borrow() {
            return;
        }
        while self.cancel_rx.changed().await.is_ok() {
            if *self.cancel_rx.borrow() {
                break;
            }
        }
    }
}

impl Drop for ActiveStreamHandle {
    fn drop(&mut self) {
        self.coordinator
            .unregister_if_current(&self.key, self.generation);
    }
}

type ActiveStreamKey = (TorrentId, String);
type ActiveStreamEntry = (u64, watch::Sender<bool>);

/// Resolved file/piece schedule returned by [`resolve_stream_target`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedStreamTarget {
    pub file_base_offset: u64,
    pub spec: ByteRangeSpec,
    pub start_piece: u32,
    pub keep_end_excl: u32,
    pub deadlines: Vec<(u32, u64)>,
}

/// Coordinates active HTTP `Range` streams per `(TorrentId, stream_key)` so rapid seeks
/// cancel superseded readers and free piece deadlines immediately.
#[derive(Default)]
pub struct StreamCoordinator {
    active: Mutex<HashMap<ActiveStreamKey, ActiveStreamEntry>>,
    next_gen: Mutex<u64>,
}

impl StreamCoordinator {
    /// Registers a new active stream for `(id, stream_key)`, immediately cancelling any
    /// prior reader sharing that `(id, stream_key)`.
    pub fn register_seek(
        self: &Arc<Self>,
        id: TorrentId,
        stream_key: impl Into<String>,
    ) -> ActiveStreamHandle {
        let key_str = stream_key.into();
        let key = (id, key_str);
        let gen_id = {
            let mut ng = self.next_gen.lock();
            let g = *ng;
            *ng = ng.saturating_add(1);
            g
        };
        let (tx, rx) = watch::channel(false);
        let prev = self.active.lock().insert(key.clone(), (gen_id, tx));
        if let Some((_, old_tx)) = prev {
            let _ = old_tx.send(true);
        }
        ActiveStreamHandle {
            coordinator: Arc::clone(self),
            key,
            generation: gen_id,
            cancel_rx: rx,
        }
    }

    /// Cancels all active streams belonging to `id` (e.g. when torrent is paused/removed).
    pub fn cancel_all_for_torrent(&self, id: TorrentId) {
        let mut guard = self.active.lock();
        let keys: Vec<(TorrentId, String)> = guard
            .keys()
            .filter(|(tid, _)| *tid == id)
            .cloned()
            .collect();
        for k in keys {
            if let Some((_, tx)) = guard.remove(&k) {
                let _ = tx.send(true);
            }
        }
    }

    fn unregister_if_current(&self, key: &(TorrentId, String), generation: u64) {
        let mut guard = self.active.lock();
        if let Some((cur_gen, _)) = guard.get(key)
            && *cur_gen == generation
        {
            guard.remove(key);
        }
    }

    /// Returns number of currently active registered streams.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.lock().len()
    }
}

/// Resolves the target file inside `info` and computes the global piece window + deadlines
/// covering `range`.
pub fn resolve_stream_target(
    info: &TorrentStreamInfo,
    file_index: Option<usize>,
    range: Option<&str>,
    now_ms: u64,
) -> Result<ResolvedStreamTarget, ControlError> {
    let target_file = match file_index {
        Some(idx) => info
            .files
            .iter()
            .find(|f| !f.is_pad && f.file_index == idx)
            .ok_or_else(|| ControlError::NotFound(format!("stream file index {idx} not found")))?,
        None => info
            .files
            .iter()
            .find(|f| !f.is_pad && f.length > 0)
            .ok_or_else(|| ControlError::NotFound("torrent has no streamable files".to_owned()))?,
    };

    let spec = parse_http_range_header(range, target_file.length)?;
    if spec.content_length() == 0 || info.piece_length == 0 || info.num_pieces == 0 {
        return Ok(ResolvedStreamTarget {
            file_base_offset: target_file.start_offset,
            spec,
            start_piece: 0,
            keep_end_excl: 0,
            deadlines: Vec::new(),
        });
    }

    let abs_start = target_file.start_offset.saturating_add(spec.start);
    let piece_len = u64::from(info.piece_length.max(1));
    let start_piece = u32::try_from(abs_start.checked_div(piece_len).unwrap_or(0))
        .unwrap_or(info.num_pieces.saturating_sub(1))
        .min(info.num_pieces.saturating_sub(1));
    let file_end_piece = u32::try_from(
        target_file
            .start_offset
            .saturating_add(target_file.length.saturating_sub(1))
            .checked_div(piece_len)
            .unwrap_or(0),
    )
    .unwrap_or(info.num_pieces.saturating_sub(1))
    .min(info.num_pieces.saturating_sub(1));

    let keep_end_excl = start_piece
        .saturating_add(DEFAULT_STREAM_LOOKAHEAD_PIECES)
        .min(file_end_piece.saturating_add(1))
        .max(start_piece.saturating_add(1));

    let mut deadlines = Vec::new();
    for offset_idx in 0..DEFAULT_STREAM_LOOKAHEAD_PIECES {
        let p = start_piece.saturating_add(offset_idx);
        if p >= keep_end_excl {
            break;
        }
        let dl =
            now_ms.saturating_add(250_u64.saturating_mul(u64::from(offset_idx.saturating_add(1))));
        deadlines.push((p, dl));
    }

    Ok(ResolvedStreamTarget {
        file_base_offset: target_file.start_offset,
        spec,
        start_piece,
        keep_end_excl,
        deadlines,
    })
}

/// Streams a single byte chunk from `session.disk().read_block` cleanly without holding any
/// write-pool permits, waiting for `PiecePassed` if the needed piece is still downloading and
/// aborting immediately on `handle.cancelled()` (new seek or client drop).
pub async fn stream_next_range_chunk(
    session: &SessionHandle,
    id: TorrentId,
    info: &TorrentStreamInfo,
    abs_pos: u64,
    remaining: u64,
    handle: &mut ActiveStreamHandle,
) -> Result<Option<Vec<u8>>, ControlError> {
    if remaining == 0 || handle.is_cancelled() {
        return Ok(None);
    }
    let piece_len = u64::from(info.piece_length.max(1));
    let piece = u32::try_from(abs_pos.checked_div(piece_len).unwrap_or(0))
        .map_err(|_| ControlError::Api(ApiError::RangeNotSatisfiable))?;
    let in_piece_offset = abs_pos.checked_rem(piece_len).unwrap_or(0);
    let block_max = u64::try_from(BLOCK_SIZE).unwrap_or(16_384).max(1);
    let piece_left = piece_len.saturating_sub(in_piece_offset);
    let chunk_len_u64 = remaining.min(piece_left).min(block_max);
    let chunk_len = u32::try_from(chunk_len_u64)
        .map_err(|_| ControlError::Api(ApiError::RangeNotSatisfiable))?;
    let off_u32 = u32::try_from(in_piece_offset)
        .map_err(|_| ControlError::Api(ApiError::RangeNotSatisfiable))?;

    // Wait until `piece` is acquired, subscribing before checking to prevent missed pass/removal races.
    loop {
        if handle.is_cancelled() {
            return Ok(None);
        }
        let mut events = session.subscribe_events();
        match session.has_piece(id, piece).await {
            Ok(true) => break,
            Ok(false) => {}
            Err(_) => {
                return Err(ControlError::NotFound("torrent removed".to_owned()));
            }
        }
        loop {
            tokio::select! {
                biased;
                () = handle.cancelled() => return Ok(None),
                ev = events.recv() => {
                    match ev {
                        Ok(SwarmEvent::PiecePassed { id: ev_id, piece: ev_p })
                            if ev_id == id && ev_p == piece =>
                        {
                            break;
                        }
                        Ok(SwarmEvent::TorrentRemoved { id: ev_id }) if ev_id == id => {
                            return Err(ControlError::NotFound("torrent removed".to_owned()));
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => break,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            return Err(ControlError::NotFound("session closed".to_owned()));
                        }
                    }
                }
            }
        }
    }

    if handle.is_cancelled() {
        return Ok(None);
    }

    let disk = session.disk();
    let read_fut = disk.read_block(BlockRef {
        torrent: id,
        piece,
        offset: off_u32,
        len: chunk_len,
    });
    let slab = tokio::select! {
        biased;
        () = handle.cancelled() => return Ok(None),
        res = read_fut => res.map_err(|e| ControlError::Api(ApiError::Core(bt_core::CoreError::Disk(e))))?,
    };

    let len_usize =
        usize::try_from(chunk_len).map_err(|_| ControlError::Api(ApiError::RangeNotSatisfiable))?;
    let slice = slab.as_slice().get(..len_usize).ok_or_else(|| {
        ControlError::Internal("disk slab shorter than requested range".to_owned())
    })?;
    let out = slice.to_vec();
    drop(slab);
    Ok(Some(out))
}
