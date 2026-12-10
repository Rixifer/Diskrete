//! Pure-Rust RFC 6455 WebSocket handshake and frame codec (`bt-api`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha1::{Digest as _, Sha1};

use crate::error::ControlError;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Maximum decoded WebSocket payload frame size (`4 MiB`).
pub const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum RFC 6455 §5.5 WebSocket control frame payload (`125` bytes).
pub const MAX_WS_CONTROL_PAYLOAD_BYTES: usize = 125;

/// Decoded RFC 6455 frame opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsOpcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl WsOpcode {
    const fn from_nibble(op: u8) -> Option<Self> {
        match op {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }

    const fn to_nibble(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
        }
    }

    /// Returns `true` for RFC 6455 §5.5 control frames (`Close`, `Ping`, `Pong`).
    #[must_use]
    pub const fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// Decoded single RFC 6455 WebSocket frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: WsOpcode,
    pub payload: Vec<u8>,
}

/// Computes the exact RFC 6455 `Sec-WebSocket-Accept` digest for `sec_websocket_key`.
#[must_use]
pub fn compute_websocket_accept(sec_websocket_key: &str) -> String {
    let mut sha1 = Sha1::new();
    sha1.update(sec_websocket_key.trim().as_bytes());
    sha1.update(WS_GUID.as_bytes());
    let digest = sha1.finalize();
    STANDARD.encode(digest)
}

/// Encodes an RFC 6455 frame. When `mask_key` is `Some(k)`, masks payload (client->server).
#[must_use]
pub fn encode_ws_frame(opcode: WsOpcode, payload: &[u8], mask_key: Option<[u8; 4]>) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(len.saturating_add(14));
    out.push(0x80 | opcode.to_nibble());

    let mask_bit = if mask_key.is_some() { 0x80_u8 } else { 0_u8 };
    if len < 126 {
        let len_u8 = u8::try_from(len).unwrap_or(0);
        out.push(mask_bit | len_u8);
    } else if len <= usize::from(u16::MAX) {
        out.push(mask_bit | 126);
        let len_u16 = u16::try_from(len).unwrap_or(u16::MAX);
        out.extend_from_slice(&len_u16.to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
        out.extend_from_slice(&len_u64.to_be_bytes());
    }

    if let Some(mask) = mask_key {
        out.extend_from_slice(&mask);
        for (idx, &b) in payload.iter().enumerate() {
            let m = mask.get(idx & 3).copied().unwrap_or(0);
            out.push(b ^ m);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

/// Attempts to parse one complete RFC 6455 frame from `buf`.
///
/// Returns `Ok(Some((frame, consumed_bytes)))` if complete, `Ok(None)` if more bytes needed,
/// or `Err` on malformed/oversized/unmasked-when-required frame.
pub fn try_decode_ws_frame(
    buf: &[u8],
    require_masked: bool,
) -> Result<Option<(WsFrame, usize)>, ControlError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = *buf
        .first()
        .ok_or_else(|| ControlError::BadRequest("empty ws frame".to_owned()))?;
    let b1 = *buf
        .get(1)
        .ok_or_else(|| ControlError::BadRequest("truncated ws frame".to_owned()))?;
    let fin = (b0 & 0x80) != 0;
    let rsv = b0 & 0x70;
    if rsv != 0 {
        return Err(ControlError::BadRequest(
            "non-zero WebSocket RSV bits without negotiated extension".to_owned(),
        ));
    }
    let opcode = WsOpcode::from_nibble(b0 & 0x0F).ok_or_else(|| {
        ControlError::BadRequest(format!("unsupported WebSocket opcode 0x{:x}", b0 & 0x0F))
    })?;
    let masked = (b1 & 0x80) != 0;
    if require_masked && !masked {
        return Err(ControlError::BadRequest(
            "client WebSocket frames MUST be masked per RFC 6455".to_owned(),
        ));
    }

    let mut pos = 2_usize;
    let payload_len = match b1 & 0x7F {
        126 => {
            if buf.len() < pos.saturating_add(2) {
                return Ok(None);
            }
            let hi = buf.get(pos).copied().unwrap_or(0);
            let lo = buf.get(pos.saturating_add(1)).copied().unwrap_or(0);
            pos = pos.saturating_add(2);
            usize::from(u16::from_be_bytes([hi, lo]))
        }
        127 => {
            if buf.len() < pos.saturating_add(8) {
                return Ok(None);
            }
            let slice = buf.get(pos..pos.saturating_add(8)).unwrap_or(&[]);
            let mut arr = [0_u8; 8];
            if slice.len() != 8 {
                return Ok(None);
            }
            arr.copy_from_slice(slice);
            pos = pos.saturating_add(8);
            let len_u64 = u64::from_be_bytes(arr);
            if opcode.is_control()
                && (!fin || len_u64 > u64::try_from(MAX_WS_CONTROL_PAYLOAD_BYTES).unwrap_or(125))
            {
                return Err(ControlError::BadRequest(
                    "RFC 6455 §5.5 control frames MUST have FIN=1 and payload_len <= 125"
                        .to_owned(),
                ));
            }
            if len_u64 > u64::try_from(MAX_WS_FRAME_BYTES).unwrap_or(u64::MAX) {
                return Err(ControlError::PayloadTooLarge);
            }
            usize::try_from(len_u64).map_err(|_| ControlError::PayloadTooLarge)?
        }
        small => usize::from(small),
    };

    if opcode.is_control() && (!fin || payload_len > MAX_WS_CONTROL_PAYLOAD_BYTES) {
        return Err(ControlError::BadRequest(
            "RFC 6455 §5.5 control frames MUST have FIN=1 and payload_len <= 125".to_owned(),
        ));
    }

    if payload_len > MAX_WS_FRAME_BYTES {
        return Err(ControlError::PayloadTooLarge);
    }

    let mask_key = if masked {
        if buf.len() < pos.saturating_add(4) {
            return Ok(None);
        }
        let mut m = [0_u8; 4];
        if let Some(ms) = buf.get(pos..pos.saturating_add(4)) {
            m.copy_from_slice(ms);
        }
        pos = pos.saturating_add(4);
        Some(m)
    } else {
        None
    };

    let end = pos
        .checked_add(payload_len)
        .ok_or(ControlError::PayloadTooLarge)?;
    if buf.len() < end {
        return Ok(None);
    }

    let raw_payload = buf.get(pos..end).unwrap_or(&[]);
    let mut payload = Vec::with_capacity(payload_len);
    if let Some(mask) = mask_key {
        for (idx, &b) in raw_payload.iter().enumerate() {
            payload.push(b ^ mask.get(idx & 3).copied().unwrap_or(0));
        }
    } else {
        payload.extend_from_slice(raw_payload);
    }

    Ok(Some((
        WsFrame {
            fin,
            opcode,
            payload,
        },
        end,
    )))
}

#[cfg(test)]
mod tests {
    use super::compute_websocket_accept;

    #[test]
    fn compute_websocket_accept_matches_rfc6455_vector() {
        assert_eq!(
            compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_eq!(
            compute_websocket_accept("  dGhlIHNhbXBsZSBub25jZQ== \t "),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}
