//! Clean-room BEP 29 uTP wire codec with bounded extension chaining and
//! full-window Selective ACK (SACK) bitmasks.

use crate::UtpError;
use crate::seq::seq_diff;

/// BEP 29 protocol version (`1`).
pub const UTP_VERSION: u8 = 1;
/// Fixed size of the BEP 29 uTP base header in bytes.
pub const UTP_HEADER_LEN: usize = 20;
/// Hard cap on chained header extensions per datagram (`>16` rejected).
pub const MAX_EXTENSIONS: usize = 16;
/// Maximum supported SACK bitmask payload in bytes (`63 * 4 = 252` bytes = `2,016` bits).
pub const MAX_SACK_BYTES: usize = 252;
/// Maximum payload bytes of a single wire extension (`u8::MAX`).
pub const MAX_SINGLE_EXT_BYTES: usize = 255;

/// Extension ID indicating end of extension chain.
pub const EXT_NONE: u8 = 0;
/// Extension ID for BEP 29 Selective ACK bitmask.
pub const EXT_SACK: u8 = 1;
/// Deprecated BEP 29 extension-bits ID (8 bytes; skipped cleanly if received).
pub const EXT_EXT_BITS: u8 = 2;
/// Libtorrent close-reason extension ID (4-byte big-endian code).
pub const EXT_CLOSE_REASON: u8 = 3;
/// Clean-room padding extension ID used for non-corrupting PLPMTUD probes.
pub const EXT_PADDING: u8 = 4;

/// BEP 29 uTP packet types (`0..=4`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PacketType {
    /// `ST_DATA` (0): payload data segment.
    Data = 0,
    /// `ST_FIN` (1): graceful end-of-stream marker.
    Fin = 1,
    /// `ST_STATE` (2): pure ACK / SYN-ACK / window-update / keepalive.
    State = 2,
    /// `ST_RESET` (3): immediate connection abort.
    Reset = 3,
    /// `ST_SYN` (4): connection initiation.
    Syn = 4,
}

impl PacketType {
    /// Parses the 4-bit packet type nibble from the first header byte.
    pub fn try_from_u8(raw: u8) -> Result<Self, UtpError> {
        match raw {
            0 => Ok(Self::Data),
            1 => Ok(Self::Fin),
            2 => Ok(Self::State),
            3 => Ok(Self::Reset),
            4 => Ok(Self::Syn),
            _ => Err(UtpError::InvalidHeader),
        }
    }

    /// Returns the wire 4-bit type discriminant.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Decoded 20-byte BEP 29 uTP header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtpHeader {
    pub packet_type: PacketType,
    pub version: u8,
    pub extension: u8,
    pub connection_id: u16,
    pub timestamp_us: u32,
    pub timestamp_diff_us: u32,
    pub wnd_size: u32,
    pub seq_nr: u16,
    pub ack_nr: u16,
}

impl UtpHeader {
    /// Parses the fixed 20-byte uTP header without reading extensions or payload.
    pub fn decode(buf: &[u8]) -> Result<Self, UtpError> {
        if buf.len() < UTP_HEADER_LEN {
            return Err(UtpError::InvalidHeader);
        }
        let type_ver = *buf.first().ok_or(UtpError::InvalidHeader)?;
        let version = type_ver & 0x0F;
        if version != UTP_VERSION {
            return Err(UtpError::InvalidHeader);
        }
        let packet_type = PacketType::try_from_u8(type_ver >> 4)?;
        let extension = *buf.get(1).ok_or(UtpError::InvalidHeader)?;
        let connection_id = read_be_u16(buf, 2)?;
        let timestamp_us = read_be_u32(buf, 4)?;
        let timestamp_diff_us = read_be_u32(buf, 8)?;
        let wnd_size = read_be_u32(buf, 12)?;
        let seq_nr = read_be_u16(buf, 16)?;
        let ack_nr = read_be_u16(buf, 18)?;

        Ok(Self {
            packet_type,
            version,
            extension,
            connection_id,
            timestamp_us,
            timestamp_diff_us,
            wnd_size,
            seq_nr,
            ack_nr,
        })
    }

    /// Encodes the 20-byte header with explicit `first_ext` chaining byte into `dst`.
    pub fn encode_into(&self, first_ext: u8, dst: &mut Vec<u8>) {
        let type_ver = (self.packet_type.as_u8() << 4) | (UTP_VERSION & 0x0F);
        dst.push(type_ver);
        dst.push(first_ext);
        dst.extend_from_slice(&self.connection_id.to_be_bytes());
        dst.extend_from_slice(&self.timestamp_us.to_be_bytes());
        dst.extend_from_slice(&self.timestamp_diff_us.to_be_bytes());
        dst.extend_from_slice(&self.wnd_size.to_be_bytes());
        dst.extend_from_slice(&self.seq_nr.to_be_bytes());
        dst.extend_from_slice(&self.ack_nr.to_be_bytes());
    }
}

/// Selective ACK (SACK) bitmask supporting up to `2,016` out-of-order packets
/// (`252` bytes = `63 * 4` bytes) with zero heap allocation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SelectiveAck {
    bytes: [u8; MAX_SACK_BYTES],
    len: u8,
}

impl core::fmt::Debug for SelectiveAck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SelectiveAck")
            .field("byte_len", &self.len)
            .field("bits_set", &self.count_ones())
            .finish()
    }
}

impl SelectiveAck {
    /// Creates a zeroed SACK bitmask sized to `byte_len` (must be `4..=252` and a multiple of 4).
    pub fn new(byte_len: usize) -> Result<Self, UtpError> {
        if byte_len == 0 || byte_len > MAX_SACK_BYTES || !byte_len.is_multiple_of(4) {
            return Err(UtpError::TooManyExtensions);
        }
        let len = u8::try_from(byte_len).map_err(|_| UtpError::TooManyExtensions)?;
        Ok(Self {
            bytes: [0_u8; MAX_SACK_BYTES],
            len,
        })
    }

    /// Parses a wire SACK payload enforcing BEP 29 length validity (`>= 4`, `<= 252`, `% 4 == 0`).
    pub fn from_wire(raw: &[u8]) -> Result<Self, UtpError> {
        let mut sack = Self::new(raw.len())?;
        if let Some(dst) = sack.bytes.get_mut(..raw.len()) {
            dst.copy_from_slice(raw);
        }
        Ok(sack)
    }

    /// Returns the active wire byte slice of this SACK bitmask.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Returns the byte length of the wire SACK bitmask.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.len as usize
    }

    /// Returns the number of sequence slots represented by this bitmask.
    #[must_use]
    pub const fn bit_len(&self) -> usize {
        (self.len as usize).saturating_mul(8)
    }

    /// Marks bit `bit_idx` (`0` = `ack_nr + 2`) if within range.
    pub fn set_bit(&mut self, bit_idx: usize) {
        let byte_idx = bit_idx / 8;
        let bit_shift = bit_idx % 8;
        if byte_idx < usize::from(self.len)
            && let Some(slot) = self.bytes.get_mut(byte_idx)
        {
            *slot |= 1_u8.wrapping_shl(u32::try_from(bit_shift).unwrap_or(0));
        }
    }

    /// Returns `true` iff bit `bit_idx` is set (`0` = `ack_nr + 2`).
    #[must_use]
    pub fn is_bit_set(&self, bit_idx: usize) -> bool {
        let byte_idx = bit_idx / 8;
        let bit_shift = bit_idx % 8;
        if byte_idx >= usize::from(self.len) {
            return false;
        }
        self.bytes
            .get(byte_idx)
            .is_some_and(|b| (*b & 1_u8.wrapping_shl(u32::try_from(bit_shift).unwrap_or(0))) != 0)
    }

    /// Returns `true` iff `seq_nr` is selectively acknowledged relative to `ack_nr`.
    ///
    /// Bit `0` corresponds to `ack_nr.wrapping_add(2)`.
    #[must_use]
    pub fn is_seq_acked(&self, ack_nr: u16, seq_nr: u16) -> bool {
        let base = ack_nr.wrapping_add(2);
        let diff = seq_diff(seq_nr, base);
        if diff < 0 {
            return false;
        }
        let Ok(bit_idx) = usize::try_from(diff) else {
            return false;
        };
        self.is_bit_set(bit_idx)
    }

    /// Counts the number of acknowledged slots in this bitmask.
    #[must_use]
    pub fn count_ones(&self) -> usize {
        self.as_bytes()
            .iter()
            .map(|b| usize::try_from(b.count_ones()).unwrap_or(0))
            .sum()
    }
}

/// Decoded BEP 29 uTP datagram (header, validated extensions, and borrowed payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtpPacket<'a> {
    pub header: UtpHeader,
    pub sack: Option<SelectiveAck>,
    pub close_reason: Option<u32>,
    pub ext_count: usize,
    pub payload: &'a [u8],
}

impl<'a> UtpPacket<'a> {
    /// Decodes an untrusted UDP datagram into a validated uTP packet.
    ///
    /// Rejects truncated headers, `ver != 1`, `type > 4`, extension loops or
    /// chains exceeding `MAX_EXTENSIONS` (`16`), truncated/out-of-bounds extension
    /// payloads, malformed SACK lengths, and malformed `close_reason` lengths.
    pub fn decode(buf: &'a [u8]) -> Result<Self, UtpError> {
        let header = UtpHeader::decode(buf)?;
        let mut next_ext = header.extension;
        let mut offset = UTP_HEADER_LEN;
        let mut ext_count = 0_usize;
        let mut sack: Option<SelectiveAck> = None;
        let mut close_reason: Option<u32> = None;

        while next_ext != EXT_NONE {
            if ext_count >= MAX_EXTENSIONS {
                return Err(UtpError::TooManyExtensions);
            }
            let Some(&ext_next) = buf.get(offset) else {
                return Err(UtpError::TooManyExtensions);
            };
            let Some(&ext_len_u8) = buf.get(offset.saturating_add(1)) else {
                return Err(UtpError::TooManyExtensions);
            };
            let ext_len = usize::from(ext_len_u8);
            let body_start = offset.saturating_add(2);
            let Some(body_end) = body_start.checked_add(ext_len) else {
                return Err(UtpError::TooManyExtensions);
            };
            let Some(ext_body) = buf.get(body_start..body_end) else {
                return Err(UtpError::TooManyExtensions);
            };

            match next_ext {
                EXT_SACK => {
                    if sack.is_some() {
                        return Err(UtpError::TooManyExtensions);
                    }
                    sack = Some(SelectiveAck::from_wire(ext_body)?);
                }
                EXT_CLOSE_REASON => {
                    if ext_body.len() != 4 || close_reason.is_some() {
                        return Err(UtpError::TooManyExtensions);
                    }
                    let raw: [u8; 4] = ext_body
                        .try_into()
                        .map_err(|_| UtpError::TooManyExtensions)?;
                    close_reason = Some(u32::from_be_bytes(raw));
                }
                // `EXT_EXT_BITS`, `EXT_PADDING`, and unknown extensions are skipped cleanly per BEP 29.
                _ => {}
            }

            offset = body_end;
            next_ext = ext_next;
            ext_count = ext_count.saturating_add(1);
        }

        let payload = buf.get(offset..).unwrap_or(&[]);
        Ok(Self {
            header,
            sack,
            close_reason,
            ext_count,
            payload,
        })
    }
}

/// Encodes a uTP datagram into `dst` with properly chained extensions (`SACK`,
/// `CloseReason`, and optional PLPMTUD padding) and payload bytes.
pub fn encode_packet_into(
    header: &UtpHeader,
    sack: Option<&SelectiveAck>,
    close_reason: Option<u32>,
    padding_ext_bytes: usize,
    payload: &[u8],
    dst: &mut Vec<u8>,
) -> Result<(), UtpError> {
    dst.clear();

    let mut ext_kinds = [0_u8; MAX_EXTENSIONS];
    let mut ext_lens = [0_u8; MAX_EXTENSIONS];
    let mut num_exts = 0_usize;

    if let Some(s) = sack {
        let slot_k = ext_kinds
            .get_mut(num_exts)
            .ok_or(UtpError::TooManyExtensions)?;
        let slot_l = ext_lens
            .get_mut(num_exts)
            .ok_or(UtpError::TooManyExtensions)?;
        *slot_k = EXT_SACK;
        *slot_l = u8::try_from(s.byte_len()).map_err(|_| UtpError::TooManyExtensions)?;
        num_exts = num_exts.saturating_add(1);
    }

    if close_reason.is_some() {
        let slot_k = ext_kinds
            .get_mut(num_exts)
            .ok_or(UtpError::TooManyExtensions)?;
        let slot_l = ext_lens
            .get_mut(num_exts)
            .ok_or(UtpError::TooManyExtensions)?;
        *slot_k = EXT_CLOSE_REASON;
        *slot_l = 4;
        num_exts = num_exts.saturating_add(1);
    }

    let mut rem_pad = padding_ext_bytes;
    while rem_pad >= 2 {
        let mut payload_pad = rem_pad.saturating_sub(2).min(MAX_SINGLE_EXT_BYTES);
        if rem_pad.saturating_sub(payload_pad.saturating_add(2)) == 1 {
            payload_pad = payload_pad.saturating_sub(1);
        }
        let slot_k = ext_kinds
            .get_mut(num_exts)
            .ok_or(UtpError::TooManyExtensions)?;
        let slot_l = ext_lens
            .get_mut(num_exts)
            .ok_or(UtpError::TooManyExtensions)?;
        *slot_k = EXT_PADDING;
        *slot_l = u8::try_from(payload_pad).map_err(|_| UtpError::TooManyExtensions)?;
        num_exts = num_exts.saturating_add(1);
        rem_pad = rem_pad.saturating_sub(payload_pad.saturating_add(2));
    }

    let first_ext = if num_exts > 0 {
        *ext_kinds.first().unwrap_or(&EXT_NONE)
    } else {
        EXT_NONE
    };
    let total_ext_wire: usize = ext_lens
        .iter()
        .take(num_exts)
        .map(|&l| usize::from(l).saturating_add(2))
        .sum();
    dst.reserve(
        UTP_HEADER_LEN
            .saturating_add(total_ext_wire)
            .saturating_add(payload.len()),
    );

    header.encode_into(first_ext, dst);

    for idx in 0..num_exts {
        let kind = *ext_kinds.get(idx).unwrap_or(&EXT_NONE);
        let len_u8 = *ext_lens.get(idx).unwrap_or(&0);
        let next_kind = if idx.saturating_add(1) < num_exts {
            *ext_kinds.get(idx.saturating_add(1)).unwrap_or(&EXT_NONE)
        } else {
            EXT_NONE
        };
        dst.push(next_kind);
        dst.push(len_u8);
        match kind {
            EXT_SACK => {
                if let Some(s) = sack {
                    dst.extend_from_slice(s.as_bytes());
                }
            }
            EXT_CLOSE_REASON => {
                if let Some(code) = close_reason {
                    dst.extend_from_slice(&code.to_be_bytes());
                }
            }
            EXT_PADDING => {
                let start = dst.len();
                dst.resize(start.saturating_add(usize::from(len_u8)), 0);
            }
            _ => {}
        }
    }

    dst.extend_from_slice(payload);
    Ok(())
}

/// Computes the serialized wire length of extensions for a SACK bitmask (0 if `None`).
#[must_use]
pub const fn sack_wire_len(sack: Option<&SelectiveAck>) -> usize {
    match sack {
        Some(s) => s.byte_len().saturating_add(2),
        None => 0,
    }
}

fn read_be_u16(buf: &[u8], offset: usize) -> Result<u16, UtpError> {
    let slice = buf
        .get(offset..offset.saturating_add(2))
        .ok_or(UtpError::InvalidHeader)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| UtpError::InvalidHeader)?;
    Ok(u16::from_be_bytes(arr))
}

fn read_be_u32(buf: &[u8], offset: usize) -> Result<u32, UtpError> {
    let slice = buf
        .get(offset..offset.saturating_add(4))
        .ok_or(UtpError::InvalidHeader)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| UtpError::InvalidHeader)?;
    Ok(u32::from_be_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_packet_into_preserves_exact_padding_when_mod_257_eq_1() {
        let hdr = UtpHeader {
            packet_type: PacketType::Data,
            version: UTP_VERSION,
            extension: 0,
            connection_id: 42,
            timestamp_us: 100,
            timestamp_diff_us: 0,
            wnd_size: 65_536,
            seq_nr: 1,
            ack_nr: 0,
        };
        let payload = b"probe";
        for pad in [2_usize, 256, 257, 258, 259, 514, 515, 516] {
            let mut out = Vec::new();
            assert!(
                encode_packet_into(&hdr, None, None, pad, payload, &mut out).is_ok(),
                "pad={pad} must encode"
            );
            assert_eq!(
                out.len(),
                UTP_HEADER_LEN
                    .saturating_add(pad)
                    .saturating_add(payload.len()),
                "wire length must match exact padding={pad}"
            );
            let dec = UtpPacket::decode(&out).unwrap_or_else(|e| panic!("decode pad={pad}: {e:?}"));
            assert_eq!(dec.payload, payload);
        }
    }
}
