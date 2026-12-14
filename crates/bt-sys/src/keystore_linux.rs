//! Pure-Rust non-interactive Linux `org.freedesktop.secrets` (Secret Service) D-Bus
//! client (`bt-sys::keystore_linux`).
//!
//! Zero GPL/LGPL/OpenSSL dependencies: communicates directly over the user's
//! `DBUS_SESSION_BUS_ADDRESS` Unix domain socket using D-Bus SASL `EXTERNAL` and the
//! Secret Service `plain` session channel, never triggering interactive unlock prompts.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use zeroize::{Zeroize as _, Zeroizing};

use crate::keystore::KeystoreError;

const MAX_DBUS_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_DBUS_VARIANT_DEPTH: usize = 16;
const DBUS_PROTOCOL_VERSION: u8 = 1;

const MSG_TYPE_METHOD_CALL: u8 = 1;
const MSG_TYPE_METHOD_RETURN: u8 = 2;
const MSG_TYPE_ERROR: u8 = 3;

const HDR_PATH: u8 = 1;
const HDR_INTERFACE: u8 = 2;
const HDR_MEMBER: u8 = 3;
const HDR_ERROR_NAME: u8 = 4;
const HDR_REPLY_SERIAL: u8 = 5;
const HDR_DESTINATION: u8 = 6;
const HDR_SIGNATURE: u8 = 8;

/// Parsed Unix-domain target extracted from `DBUS_SESSION_BUS_ADDRESS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DbusUnixTarget {
    Path(String),
    Abstract(Vec<u8>),
}

/// Parses `DBUS_SESSION_BUS_ADDRESS` into an ordered list of local `unix:` endpoints,
/// rejecting remote TCP transports.
pub(crate) fn parse_dbus_session_addresses(raw: &str) -> Vec<DbusUnixTarget> {
    let mut targets = Vec::new();
    for entry in raw.split(';') {
        let entry = entry.trim();
        let Some(params) = entry.strip_prefix("unix:") else {
            continue;
        };
        for kv in params.split(',') {
            if let Some(val) = kv.strip_prefix("path=")
                && let Some(decoded) = percent_unescape_bytes(val)
                && let Ok(path_str) = String::from_utf8(decoded)
                && !path_str.is_empty()
            {
                targets.push(DbusUnixTarget::Path(path_str));
                break;
            }
            if let Some(val) = kv.strip_prefix("abstract=")
                && let Some(decoded) = percent_unescape_bytes(val)
                && !decoded.is_empty()
            {
                targets.push(DbusUnixTarget::Abstract(decoded));
                break;
            }
        }
    }
    targets
}

fn percent_unescape_bytes(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    while idx < bytes.len() {
        let &b = bytes.get(idx)?;
        if b == b'%' {
            let &hi = bytes.get(idx.saturating_add(1))?;
            let &lo = bytes.get(idx.saturating_add(2))?;
            let h = from_hex(hi)?;
            let l = from_hex(lo)?;
            out.push((h << 4) | l);
            idx = idx.saturating_add(3);
        } else {
            out.push(b);
            idx = idx.saturating_add(1);
        }
    }
    Some(out)
}

const fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Minimal D-Bus typed value subset needed for `org.freedesktop.secrets`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DbusValue {
    Byte(u8),
    Bool(bool),
    Uint32(u32),
    String(String),
    ObjectPath(String),
    Signature(String),
    ArrayBytes(Vec<u8>),
    ArrayObjectPath(Vec<String>),
    DictStringString(BTreeMap<String, String>),
    Variant(Box<DbusValue>),
    /// `(session_path, parameters, value, content_type)` Secret Service secret struct.
    SecretStruct {
        session: String,
        parameters: Vec<u8>,
        value: Vec<u8>,
        content_type: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endian {
    Little,
    Big,
}

pub(crate) struct DbusWriter {
    buf: Vec<u8>,
}

impl Drop for DbusWriter {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl DbusWriter {
    pub(crate) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(crate) fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.buf)
    }

    pub(crate) fn into_zeroizing_vec(mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(core::mem::take(&mut self.buf))
    }

    fn pad_to(&mut self, align: usize) {
        if align <= 1 {
            return;
        }
        let rem = self.buf.len().checked_rem(align).unwrap_or(0);
        if rem != 0 {
            let pad = align.saturating_sub(rem);
            self.buf.resize(self.buf.len().saturating_add(pad), 0);
        }
    }

    pub(crate) fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub(crate) fn write_bool(&mut self, v: bool) {
        self.write_u32(u32::from(v));
    }

    pub(crate) fn write_u32(&mut self, v: u32) {
        self.pad_to(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn write_string(&mut self, s: &str) -> Result<(), KeystoreError> {
        let len = u32::try_from(s.len())
            .map_err(|_| KeystoreError::InvalidData("D-Bus string exceeds u32".to_owned()))?;
        self.write_u32(len);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    pub(crate) fn write_signature(&mut self, sig: &str) -> Result<(), KeystoreError> {
        let len = u8::try_from(sig.len())
            .map_err(|_| KeystoreError::InvalidData("D-Bus signature exceeds 255".to_owned()))?;
        self.buf.push(len);
        self.buf.extend_from_slice(sig.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    pub(crate) fn write_bytes_array(&mut self, data: &[u8]) -> Result<(), KeystoreError> {
        let len = u32::try_from(data.len())
            .map_err(|_| KeystoreError::InvalidData("D-Bus byte array exceeds u32".to_owned()))?;
        self.write_u32(len);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub(crate) fn write_variant(&mut self, val: &DbusValue) -> Result<(), KeystoreError> {
        match val {
            DbusValue::String(s) => {
                self.write_signature("s")?;
                self.write_string(s)?;
            }
            DbusValue::Bool(b) => {
                self.write_signature("b")?;
                self.write_bool(*b);
            }
            DbusValue::ObjectPath(p) => {
                self.write_signature("o")?;
                self.write_string(p)?;
            }
            DbusValue::Uint32(u) => {
                self.write_signature("u")?;
                self.write_u32(*u);
            }
            DbusValue::Byte(b) => {
                self.write_signature("y")?;
                self.write_u8(*b);
            }
            DbusValue::Signature(sig) => {
                self.write_signature("g")?;
                self.write_signature(sig)?;
            }
            DbusValue::DictStringString(map) => {
                self.write_signature("a{ss}")?;
                self.write_dict_ss(map)?;
            }
            _ => {
                return Err(KeystoreError::InvalidData(
                    "unsupported D-Bus variant encoding".to_owned(),
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn write_dict_ss(
        &mut self,
        map: &BTreeMap<String, String>,
    ) -> Result<(), KeystoreError> {
        let mut inner = DbusWriter::new();
        for (k, v) in map {
            inner.pad_to(8);
            inner.write_string(k)?;
            inner.write_string(v)?;
        }
        let len = u32::try_from(inner.buf.len())
            .map_err(|_| KeystoreError::InvalidData("D-Bus dict exceeds u32".to_owned()))?;
        self.write_u32(len);
        self.pad_to(8);
        self.buf.extend_from_slice(&inner.buf);
        Ok(())
    }

    pub(crate) fn write_dict_sv(
        &mut self,
        map: &BTreeMap<String, DbusValue>,
    ) -> Result<(), KeystoreError> {
        let mut inner = DbusWriter::new();
        for (k, v) in map {
            inner.pad_to(8);
            inner.write_string(k)?;
            inner.write_variant(v)?;
        }
        let len = u32::try_from(inner.buf.len())
            .map_err(|_| KeystoreError::InvalidData("D-Bus dict exceeds u32".to_owned()))?;
        self.write_u32(len);
        self.pad_to(8);
        self.buf.extend_from_slice(&inner.buf);
        Ok(())
    }

    pub(crate) fn write_secret_struct(
        &mut self,
        session: &str,
        parameters: &[u8],
        value: &[u8],
        content_type: &str,
    ) -> Result<(), KeystoreError> {
        // Reserve enough headroom for the struct fields plus trailing fields (e.g. `replace` bool)
        // so `buf` does not reallocate and leave unzeroized copies of `value` behind.
        let needed = 64_usize
            .saturating_add(session.len())
            .saturating_add(parameters.len())
            .saturating_add(value.len())
            .saturating_add(content_type.len());
        self.buf.reserve(needed);
        self.pad_to(8);
        self.write_string(session)?;
        self.write_bytes_array(parameters)?;
        self.write_bytes_array(value)?;
        self.write_string(content_type)?;
        Ok(())
    }
}

struct DbusReader<'a> {
    data: &'a [u8],
    pos: usize,
    endian: Endian,
}

impl<'a> DbusReader<'a> {
    fn new(data: &'a [u8], endian: Endian) -> Self {
        Self {
            data,
            pos: 0,
            endian,
        }
    }

    fn align(&mut self, align: usize) -> Result<(), KeystoreError> {
        if align <= 1 {
            return Ok(());
        }
        let rem = self.pos.checked_rem(align).unwrap_or(0);
        if rem != 0 {
            let skip = align.saturating_sub(rem);
            let next = self
                .pos
                .checked_add(skip)
                .ok_or_else(|| KeystoreError::InvalidData("D-Bus offset overflow".to_owned()))?;
            if next > self.data.len() {
                return Err(KeystoreError::InvalidData(
                    "truncated D-Bus padding".to_owned(),
                ));
            }
            self.pos = next;
        }
        Ok(())
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], KeystoreError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| KeystoreError::InvalidData("D-Bus read overflow".to_owned()))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| KeystoreError::InvalidData("truncated D-Bus message".to_owned()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, KeystoreError> {
        let b = self.read_bytes(1)?;
        b.first()
            .copied()
            .ok_or_else(|| KeystoreError::InvalidData("missing u8".to_owned()))
    }

    fn read_u32(&mut self) -> Result<u32, KeystoreError> {
        self.align(4)?;
        let raw = self.read_bytes(4)?;
        let mut arr = [0_u8; 4];
        arr.copy_from_slice(raw);
        Ok(match self.endian {
            Endian::Little => u32::from_le_bytes(arr),
            Endian::Big => u32::from_be_bytes(arr),
        })
    }

    fn read_bool(&mut self) -> Result<bool, KeystoreError> {
        Ok(self.read_u32()? != 0)
    }

    fn read_string(&mut self) -> Result<String, KeystoreError> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| KeystoreError::InvalidData("string len overflow".to_owned()))?;
        let bytes = self.read_bytes(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err(KeystoreError::InvalidData(
                "D-Bus string missing NUL terminator".to_owned(),
            ));
        }
        String::from_utf8(bytes.to_vec())
            .map_err(|_| KeystoreError::InvalidData("non-UTF8 D-Bus string".to_owned()))
    }

    fn read_signature(&mut self) -> Result<String, KeystoreError> {
        let len = usize::from(self.read_u8()?);
        let bytes = self.read_bytes(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err(KeystoreError::InvalidData(
                "D-Bus signature missing NUL terminator".to_owned(),
            ));
        }
        String::from_utf8(bytes.to_vec())
            .map_err(|_| KeystoreError::InvalidData("non-UTF8 D-Bus signature".to_owned()))
    }

    fn read_bytes_array(&mut self) -> Result<Vec<u8>, KeystoreError> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| KeystoreError::InvalidData("array len overflow".to_owned()))?;
        if len > MAX_DBUS_MESSAGE_BYTES {
            return Err(KeystoreError::InvalidData(
                "D-Bus byte array exceeds maximum frame size".to_owned(),
            ));
        }
        Ok(self.read_bytes(len)?.to_vec())
    }

    fn read_object_path_array(&mut self) -> Result<Vec<String>, KeystoreError> {
        let byte_len = usize::try_from(self.read_u32()?)
            .map_err(|_| KeystoreError::InvalidData("array len overflow".to_owned()))?;
        self.align(4)?;
        let end = self
            .pos
            .checked_add(byte_len)
            .ok_or_else(|| KeystoreError::InvalidData("array end overflow".to_owned()))?;
        if end > self.data.len() {
            return Err(KeystoreError::InvalidData(
                "truncated D-Bus object path array".to_owned(),
            ));
        }
        let mut out = Vec::new();
        while self.pos < end {
            out.push(self.read_string()?);
        }
        if self.pos != end {
            return Err(KeystoreError::InvalidData(
                "misaligned D-Bus object path array".to_owned(),
            ));
        }
        Ok(out)
    }

    fn read_variant(&mut self) -> Result<DbusValue, KeystoreError> {
        self.read_variant_depth(0)
    }

    fn read_variant_depth(&mut self, depth: usize) -> Result<DbusValue, KeystoreError> {
        if depth > MAX_DBUS_VARIANT_DEPTH {
            return Err(KeystoreError::InvalidData(format!(
                "D-Bus variant nesting exceeds maximum depth of {MAX_DBUS_VARIANT_DEPTH}"
            )));
        }
        let sig = self.read_signature()?;
        self.read_by_sig_depth(&sig, depth)
    }

    fn read_by_sig(&mut self, sig: &str) -> Result<DbusValue, KeystoreError> {
        self.read_by_sig_depth(sig, 0)
    }

    fn read_by_sig_depth(&mut self, sig: &str, depth: usize) -> Result<DbusValue, KeystoreError> {
        if depth > MAX_DBUS_VARIANT_DEPTH {
            return Err(KeystoreError::InvalidData(format!(
                "D-Bus variant nesting exceeds maximum depth of {MAX_DBUS_VARIANT_DEPTH}"
            )));
        }
        match sig {
            "y" => Ok(DbusValue::Byte(self.read_u8()?)),
            "b" => Ok(DbusValue::Bool(self.read_bool()?)),
            "u" => Ok(DbusValue::Uint32(self.read_u32()?)),
            "s" => Ok(DbusValue::String(self.read_string()?)),
            "o" => Ok(DbusValue::ObjectPath(self.read_string()?)),
            "g" => Ok(DbusValue::Signature(self.read_signature()?)),
            "ay" => Ok(DbusValue::ArrayBytes(self.read_bytes_array()?)),
            "ao" => Ok(DbusValue::ArrayObjectPath(self.read_object_path_array()?)),
            "v" => {
                let next_depth = depth.checked_add(1).ok_or_else(|| {
                    KeystoreError::InvalidData("D-Bus variant depth overflow".to_owned())
                })?;
                if next_depth > MAX_DBUS_VARIANT_DEPTH {
                    return Err(KeystoreError::InvalidData(format!(
                        "D-Bus variant nesting exceeds maximum depth of {MAX_DBUS_VARIANT_DEPTH}"
                    )));
                }
                Ok(DbusValue::Variant(Box::new(
                    self.read_variant_depth(next_depth)?,
                )))
            }
            "(oayays)" => {
                self.align(8)?;
                let session = self.read_string()?;
                let parameters = self.read_bytes_array()?;
                let value = self.read_bytes_array()?;
                let content_type = self.read_string()?;
                Ok(DbusValue::SecretStruct {
                    session,
                    parameters,
                    value,
                    content_type,
                })
            }
            _ => Err(KeystoreError::InvalidData(format!(
                "unsupported D-Bus signature '{sig}'"
            ))),
        }
    }
}

/// Decoded D-Bus frame (header fields + raw body slice + body signature).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DecodedDbusMessage {
    pub(crate) msg_type: u8,
    pub(crate) serial: u32,
    pub(crate) reply_serial: Option<u32>,
    pub(crate) error_name: Option<String>,
    pub(crate) body_sig: String,
    pub(crate) endian: Endian,
    pub(crate) body: Vec<u8>,
}

impl Drop for DecodedDbusMessage {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

/// Encodes a D-Bus `METHOD_CALL` frame in little-endian wire format.
pub(crate) fn encode_dbus_method_call(
    serial: u32,
    destination: &str,
    path: &str,
    interface: &str,
    member: &str,
    body_sig: &str,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let body_len = u32::try_from(body.len())
        .map_err(|_| KeystoreError::InvalidData("D-Bus body exceeds u32".to_owned()))?;
    let mut fields = DbusWriter::new();

    let push_field = |w: &mut DbusWriter, code: u8, val: &DbusValue| -> Result<(), KeystoreError> {
        w.pad_to(8);
        w.write_u8(code);
        w.write_variant(val)
    };
    push_field(
        &mut fields,
        HDR_PATH,
        &DbusValue::ObjectPath(path.to_owned()),
    )?;
    push_field(
        &mut fields,
        HDR_INTERFACE,
        &DbusValue::String(interface.to_owned()),
    )?;
    push_field(
        &mut fields,
        HDR_MEMBER,
        &DbusValue::String(member.to_owned()),
    )?;
    push_field(
        &mut fields,
        HDR_DESTINATION,
        &DbusValue::String(destination.to_owned()),
    )?;
    if !body_sig.is_empty() {
        push_field(
            &mut fields,
            HDR_SIGNATURE,
            &DbusValue::Signature(body_sig.to_owned()),
        )?;
    }

    let fields_bytes = fields.into_zeroizing_vec();
    let mut frame = DbusWriter::new();
    frame.write_u8(b'l');
    frame.write_u8(MSG_TYPE_METHOD_CALL);
    frame.write_u8(0); // flags
    frame.write_u8(DBUS_PROTOCOL_VERSION);
    frame.write_u32(body_len);
    frame.write_u32(serial);
    frame.write_bytes_array(&fields_bytes)?;
    frame.pad_to(8);
    let mut bytes = frame.into_zeroizing_vec();
    bytes.reserve(body.len());
    bytes.extend_from_slice(body);
    Ok(bytes)
}

/// Decodes a raw D-Bus message (16-byte fixed header + padded header array + body).
pub(crate) fn decode_dbus_message(raw: &[u8]) -> Result<DecodedDbusMessage, KeystoreError> {
    if raw.len() < 16 || raw.len() > MAX_DBUS_MESSAGE_BYTES {
        return Err(KeystoreError::InvalidData(
            "D-Bus message size out of bounds".to_owned(),
        ));
    }
    let endian = match raw.first().copied() {
        Some(b'l') => Endian::Little,
        Some(b'B') => Endian::Big,
        _ => {
            return Err(KeystoreError::InvalidData(
                "invalid D-Bus endian byte".to_owned(),
            ));
        }
    };
    let msg_type = raw.get(1).copied().unwrap_or(0);
    let mut r = DbusReader::new(raw, endian);
    r.pos = 4;
    let body_len = usize::try_from(r.read_u32()?)
        .map_err(|_| KeystoreError::InvalidData("body len overflow".to_owned()))?;
    let serial = r.read_u32()?;
    let hdr_array_len = usize::try_from(r.read_u32()?)
        .map_err(|_| KeystoreError::InvalidData("header len overflow".to_owned()))?;
    let hdr_end = r
        .pos
        .checked_add(hdr_array_len)
        .ok_or_else(|| KeystoreError::InvalidData("header end overflow".to_owned()))?;
    if hdr_end > raw.len() {
        return Err(KeystoreError::InvalidData(
            "truncated D-Bus header array".to_owned(),
        ));
    }

    let mut reply_serial = None;
    let mut error_name = None;
    let mut body_sig = String::new();
    while r.pos < hdr_end {
        r.align(8)?;
        if r.pos >= hdr_end {
            break;
        }
        let code = r.read_u8()?;
        let val = r.read_variant()?;
        match (code, val) {
            (HDR_REPLY_SERIAL, DbusValue::Uint32(s)) => reply_serial = Some(s),
            (HDR_ERROR_NAME, DbusValue::String(s)) => error_name = Some(s),
            (HDR_SIGNATURE, DbusValue::Signature(s)) => body_sig = s,
            _ => {}
        }
    }
    r.pos = hdr_end;
    r.align(8)?;
    let body = r.read_bytes(body_len)?.to_vec();
    if r.pos != raw.len() {
        return Err(KeystoreError::InvalidData(
            "trailing bytes in D-Bus frame".to_owned(),
        ));
    }
    Ok(DecodedDbusMessage {
        msg_type,
        serial,
        reply_serial,
        error_name,
        body_sig,
        endian,
        body,
    })
}

fn read_dbus_frame<R: Read>(stream: &mut R) -> Result<Vec<u8>, KeystoreError> {
    let mut fixed = [0_u8; 16];
    stream
        .read_exact(&mut fixed)
        .map_err(|e| KeystoreError::Unavailable(format!("D-Bus read error: {e}")))?;
    let endian = match fixed.first().copied() {
        Some(b'l') => Endian::Little,
        Some(b'B') => Endian::Big,
        _ => {
            return Err(KeystoreError::InvalidData(
                "invalid D-Bus frame endianness".to_owned(),
            ));
        }
    };
    let read_u32_at = |offset: usize| -> Result<usize, KeystoreError> {
        let slice = fixed
            .get(offset..offset.saturating_add(4))
            .ok_or_else(|| KeystoreError::InvalidData("short D-Bus header".to_owned()))?;
        let mut arr = [0_u8; 4];
        arr.copy_from_slice(slice);
        let v = match endian {
            Endian::Little => u32::from_le_bytes(arr),
            Endian::Big => u32::from_be_bytes(arr),
        };
        usize::try_from(v)
            .map_err(|_| KeystoreError::InvalidData("D-Bus length overflow".to_owned()))
    };

    let body_len = read_u32_at(4)?;
    let hdr_len = read_u32_at(12)?;
    let hdr_rem = hdr_len.checked_rem(8).unwrap_or(0);
    let padded_hdr_rem = if hdr_rem == 0 {
        0
    } else {
        8_usize.saturating_sub(hdr_rem)
    };
    let rest_len = hdr_len
        .checked_add(padded_hdr_rem)
        .and_then(|v| v.checked_add(body_len))
        .ok_or_else(|| KeystoreError::InvalidData("D-Bus frame length overflow".to_owned()))?;
    let total_len = 16_usize
        .checked_add(rest_len)
        .ok_or_else(|| KeystoreError::InvalidData("D-Bus frame length overflow".to_owned()))?;
    if total_len > MAX_DBUS_MESSAGE_BYTES {
        return Err(KeystoreError::InvalidData(
            "D-Bus frame exceeds 1 MiB limit".to_owned(),
        ));
    }
    let mut frame = vec![0_u8; total_len];
    if let Some(dst) = frame.get_mut(..16) {
        dst.copy_from_slice(&fixed);
    }
    if let Some(rest) = frame.get_mut(16..) {
        stream
            .read_exact(rest)
            .map_err(|e| KeystoreError::Unavailable(format!("D-Bus body read error: {e}")))?;
    }
    Ok(frame)
}

fn read_line_crlf<R: Read>(stream: &mut R) -> Result<String, KeystoreError> {
    let mut out = Vec::with_capacity(64);
    let mut byte = [0_u8; 1];
    while out.len() < 1024 {
        stream
            .read_exact(&mut byte)
            .map_err(|e| KeystoreError::Unavailable(format!("D-Bus SASL read failed: {e}")))?;
        let b = byte[0];
        out.push(b);
        if out.ends_with(b"\r\n") {
            return String::from_utf8(out)
                .map_err(|_| KeystoreError::InvalidData("non-UTF8 D-Bus SASL line".to_owned()));
        }
    }
    Err(KeystoreError::InvalidData(
        "D-Bus SASL response exceeded line limit".to_owned(),
    ))
}

fn encode_uid_external_hex(uid: u32) -> String {
    let uid_str = uid.to_string();
    let mut hex = String::with_capacity(uid_str.len().saturating_mul(2));
    for b in uid_str.as_bytes() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex.push(char::from(*HEX.get(usize::from(b >> 4)).unwrap_or(&b'0')));
        hex.push(char::from(*HEX.get(usize::from(b & 0x0F)).unwrap_or(&b'0')));
    }
    hex
}

struct DbusClient<S: Read + Write> {
    stream: S,
    next_serial: u32,
}

impl<S: Read + Write> DbusClient<S> {
    fn authenticate(mut stream: S, uid: u32) -> Result<Self, KeystoreError> {
        let auth_hex = encode_uid_external_hex(uid);
        let init = format!("\0AUTH EXTERNAL {auth_hex}\r\n");
        stream
            .write_all(init.as_bytes())
            .map_err(|e| KeystoreError::Unavailable(format!("D-Bus SASL write failed: {e}")))?;
        let line = read_line_crlf(&mut stream)?;
        if !line.starts_with("OK ") {
            return Err(KeystoreError::Unavailable(
                "D-Bus SASL EXTERNAL authentication rejected".to_owned(),
            ));
        }
        stream
            .write_all(b"BEGIN\r\n")
            .map_err(|e| KeystoreError::Unavailable(format!("D-Bus BEGIN write failed: {e}")))?;
        stream
            .flush()
            .map_err(|e| KeystoreError::Unavailable(format!("D-Bus flush failed: {e}")))?;

        let mut client = Self {
            stream,
            next_serial: 1,
        };
        let _hello = client.call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            "",
            &[],
        )?;
        Ok(client)
    }

    fn call(
        &mut self,
        dest: &str,
        path: &str,
        iface: &str,
        member: &str,
        body_sig: &str,
        body: &[u8],
    ) -> Result<DecodedDbusMessage, KeystoreError> {
        let serial = self.next_serial;
        self.next_serial = self.next_serial.saturating_add(1).max(1);
        let mut req = encode_dbus_method_call(serial, dest, path, iface, member, body_sig, body)?;
        let write_res = self
            .stream
            .write_all(&req)
            .map_err(|e| KeystoreError::Unavailable(format!("D-Bus send failed: {e}")));
        req.zeroize();
        write_res?;
        self.stream
            .flush()
            .map_err(|e| KeystoreError::Unavailable(format!("D-Bus flush failed: {e}")))?;

        for _ in 0..64_u32 {
            let mut raw = Zeroizing::new(read_dbus_frame(&mut self.stream)?);
            let msg_res = decode_dbus_message(&raw);
            raw.zeroize();
            let msg = msg_res?;
            if msg.reply_serial != Some(serial) {
                continue;
            }
            if msg.msg_type == MSG_TYPE_ERROR {
                let err_name = msg.error_name.as_deref().unwrap_or("D-Bus error");
                if err_name.contains("ServiceUnknown")
                    || err_name.contains("NameHasNoOwner")
                    || err_name.contains("AccessDenied")
                    || err_name.contains("NotSupported")
                    || err_name.contains("IsLocked")
                {
                    return Err(KeystoreError::Unavailable(format!(
                        "Secret Service unavailable ({err_name})"
                    )));
                }
                return Err(KeystoreError::OsFailure(format!(
                    "Secret Service D-Bus error: {err_name}"
                )));
            }
            if msg.msg_type == MSG_TYPE_METHOD_RETURN {
                return Ok(msg);
            }
        }
        Err(KeystoreError::Unavailable(
            "timed out waiting for matching D-Bus reply".to_owned(),
        ))
    }
}

struct SessionCloseGuard<'a, S: Read + Write> {
    client: &'a mut DbusClient<S>,
    session_path: String,
}

impl<S: Read + Write> Drop for SessionCloseGuard<'_, S> {
    fn drop(&mut self) {
        let _ = self.client.call(
            "org.freedesktop.secrets",
            &self.session_path,
            "org.freedesktop.Secret.Session",
            "Close",
            "",
            &[],
        );
    }
}

fn read_default_collection<S: Read + Write>(
    client: &mut DbusClient<S>,
) -> Result<String, KeystoreError> {
    let mut w = DbusWriter::new();
    w.write_string("default")?;
    let reply = client.call(
        "org.freedesktop.secrets",
        "/org/freedesktop/secrets",
        "org.freedesktop.Secret.Service",
        "ReadAlias",
        "s",
        &w.into_vec(),
    )?;
    let mut r = DbusReader::new(&reply.body, reply.endian);
    let path = r.read_string()?;
    if path.is_empty() || path == "/" {
        return Err(KeystoreError::Unavailable(
            "no default Secret Service collection is configured".to_owned(),
        ));
    }
    Ok(path)
}

fn is_object_locked<S: Read + Write>(
    client: &mut DbusClient<S>,
    path: &str,
    iface: &str,
) -> Result<bool, KeystoreError> {
    let mut w = DbusWriter::new();
    w.write_string(iface)?;
    w.write_string("Locked")?;
    let reply = client.call(
        "org.freedesktop.secrets",
        path,
        "org.freedesktop.DBus.Properties",
        "Get",
        "ss",
        &w.into_vec(),
    )?;
    let mut r = DbusReader::new(&reply.body, reply.endian);
    match r.read_variant()? {
        DbusValue::Bool(locked) => Ok(locked),
        _ => Err(KeystoreError::Unavailable(
            "unexpected Locked property type from Secret Service".to_owned(),
        )),
    }
}

fn open_plain_session<S: Read + Write>(
    client: &mut DbusClient<S>,
) -> Result<String, KeystoreError> {
    let mut w = DbusWriter::new();
    w.write_string("plain")?;
    w.write_variant(&DbusValue::String(String::new()))?;
    let reply = client.call(
        "org.freedesktop.secrets",
        "/org/freedesktop/secrets",
        "org.freedesktop.Secret.Service",
        "OpenSession",
        "sv",
        &w.into_vec(),
    )?;
    let mut r = DbusReader::new(&reply.body, reply.endian);
    let _out = r.read_variant()?;
    let session_path = r.read_string()?;
    if session_path.is_empty() || session_path == "/" {
        return Err(KeystoreError::Unavailable(
            "Secret Service returned empty session path".to_owned(),
        ));
    }
    Ok(session_path)
}

/// Probes whether `org.freedesktop.secrets` has an unlocked default collection and accepts a
/// non-interactive `plain` session on `stream`.
pub(crate) fn probe_secret_service_on_stream<S: Read + Write>(
    stream: S,
    uid: u32,
) -> Result<(), KeystoreError> {
    let mut client = DbusClient::authenticate(stream, uid)?;
    let col_path = read_default_collection(&mut client)?;
    if is_object_locked(&mut client, &col_path, "org.freedesktop.Secret.Collection")? {
        return Err(KeystoreError::Unavailable(
            "default Secret Service collection is locked".to_owned(),
        ));
    }
    let session_path = open_plain_session(&mut client)?;
    let _close_guard = SessionCloseGuard {
        client: &mut client,
        session_path,
    };
    Ok(())
}

/// Reads (or creates when `create_if_missing` is `true`) the 32-byte master KEK from a
/// Secret Service provider speaking D-Bus over `stream`.
pub(crate) fn fetch_or_create_kek_on_stream<S: Read + Write>(
    stream: S,
    uid: u32,
    create_if_missing: bool,
) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let mut client = DbusClient::authenticate(stream, uid)?;
    let col_path = read_default_collection(&mut client)?;
    if is_object_locked(&mut client, &col_path, "org.freedesktop.Secret.Collection")? {
        return Err(KeystoreError::Unavailable(
            "default Secret Service collection is locked".to_owned(),
        ));
    }
    let session_path = open_plain_session(&mut client)?;
    let guard = SessionCloseGuard {
        client: &mut client,
        session_path: session_path.clone(),
    };

    let attrs = BTreeMap::from([
        (
            "service".to_owned(),
            crate::keystore::KEYSTORE_SERVICE.to_owned(),
        ),
        (
            "account".to_owned(),
            crate::keystore::KEYSTORE_ACCOUNT.to_owned(),
        ),
    ]);
    let mut search_w = DbusWriter::new();
    search_w.write_dict_ss(&attrs)?;
    let search_reply = guard.client.call(
        "org.freedesktop.secrets",
        &col_path,
        "org.freedesktop.Secret.Collection",
        "SearchItems",
        "a{ss}",
        &search_w.into_vec(),
    )?;
    let mut sr = DbusReader::new(&search_reply.body, search_reply.endian);
    let found_items = sr.read_object_path_array()?;

    if let Some(item_path) = found_items.first() {
        if is_object_locked(guard.client, item_path, "org.freedesktop.Secret.Item")? {
            return Err(KeystoreError::Unavailable(
                "Secret Service KEK item is locked".to_owned(),
            ));
        }
        let mut get_w = DbusWriter::new();
        get_w.write_string(&session_path)?;
        let get_reply = guard.client.call(
            "org.freedesktop.secrets",
            item_path,
            "org.freedesktop.Secret.Item",
            "GetSecret",
            "o",
            &get_w.into_vec(),
        )?;
        let mut gr = DbusReader::new(&get_reply.body, get_reply.endian);
        let DbusValue::SecretStruct { mut value, .. } = gr.read_by_sig("(oayays)")? else {
            return Err(KeystoreError::InvalidData(
                "unexpected GetSecret payload".to_owned(),
            ));
        };
        let decoded = crate::keystore::decode_kek_bytes(&value);
        value.zeroize();
        return decoded;
    }

    if !create_if_missing {
        return Err(KeystoreError::OsFailure(
            "Diskrete master KEK not found in Secret Service".to_owned(),
        ));
    }

    let kek = crate::keystore::generate_random_kek()?;
    let mut hex_kek = crate::keystore::encode_kek_hex(&kek);

    let mut props = BTreeMap::new();
    props.insert(
        "org.freedesktop.Secret.Item.Label".to_owned(),
        DbusValue::String("Diskrete Vault Master Key".to_owned()),
    );
    props.insert(
        "org.freedesktop.Secret.Item.Attributes".to_owned(),
        DbusValue::DictStringString(attrs),
    );
    let mut create_body = DbusWriter::new();
    create_body.write_dict_sv(&props)?;
    let write_secret_res =
        create_body.write_secret_struct(&session_path, &[], &hex_kek, "text/plain; charset=utf8");
    hex_kek.zeroize();
    write_secret_res?;
    create_body.write_bool(true); // replace = true
    let create_body_bytes = create_body.into_zeroizing_vec();

    let create_reply = guard.client.call(
        "org.freedesktop.secrets",
        &col_path,
        "org.freedesktop.Secret.Collection",
        "CreateItem",
        "a{sv}(oayays)b",
        &create_body_bytes,
    )?;
    drop(create_body_bytes);
    let mut cr = DbusReader::new(&create_reply.body, create_reply.endian);
    let item_path = cr.read_string()?;
    let prompt_path = cr.read_string()?;
    if (!prompt_path.is_empty() && prompt_path != "/") || item_path.is_empty() || item_path == "/" {
        return Err(KeystoreError::Unavailable(
            "Secret Service requested interactive prompt to store master KEK".to_owned(),
        ));
    }

    Ok(kek)
}

#[cfg(all(target_os = "linux", not(miri)))]
mod platform {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use zeroize::Zeroizing;

    use super::{
        DbusUnixTarget, fetch_or_create_kek_on_stream, parse_dbus_session_addresses,
        probe_secret_service_on_stream,
    };
    use crate::keystore::{KeystoreBackend, KeystoreError};

    fn connect_session_bus() -> Result<(UnixStream, u32), KeystoreError> {
        let addr = std::env::var("DBUS_SESSION_BUS_ADDRESS").map_err(|_| {
            KeystoreError::Unavailable("DBUS_SESSION_BUS_ADDRESS is not set".to_owned())
        })?;
        let targets = parse_dbus_session_addresses(&addr);
        if targets.is_empty() {
            return Err(KeystoreError::Unavailable(
                "no unix: endpoint in DBUS_SESSION_BUS_ADDRESS".to_owned(),
            ));
        }

        let mut last_err = None;
        for target in targets {
            let stream_res = match target {
                DbusUnixTarget::Path(p) => UnixStream::connect(p),
                DbusUnixTarget::Abstract(bytes) => {
                    use std::os::linux::net::SocketAddrExt as _;
                    use std::os::unix::net::SocketAddr;
                    SocketAddr::from_abstract_name(&bytes)
                        .and_then(|sa| UnixStream::connect_addr(&sa))
                }
            };
            match stream_res {
                Ok(stream) => {
                    let timeout = Some(Duration::from_secs(2));
                    let _ = stream.set_read_timeout(timeout);
                    let _ = stream.set_write_timeout(timeout);
                    // SAFETY: `geteuid()` takes no pointers and returns the calling process EUID.
                    let uid = unsafe { libc::geteuid() };
                    return Ok((stream, uid));
                }
                Err(err) => last_err = Some(err),
            }
        }
        Err(KeystoreError::Unavailable(format!(
            "failed connecting to D-Bus session bus: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_owned())
        )))
    }

    pub(super) fn probe_backend_impl() -> KeystoreBackend {
        let Ok((stream, uid)) = connect_session_bus() else {
            return KeystoreBackend::Unavailable;
        };
        if probe_secret_service_on_stream(stream, uid).is_ok() {
            KeystoreBackend::LinuxSecretService
        } else {
            KeystoreBackend::Unavailable
        }
    }

    pub(super) fn get_or_create_kek_impl(
        create_if_missing: bool,
    ) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        let (stream, uid) = connect_session_bus()?;
        fetch_or_create_kek_on_stream(stream, uid, create_if_missing)
    }
}

#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn probe_backend() -> crate::keystore::KeystoreBackend {
    platform::probe_backend_impl()
}

#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn get_or_create_kek() -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    platform::get_or_create_kek_impl(true)
}

#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn get_existing_kek() -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    platform::get_or_create_kek_impl(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_parse_dbus_session_addresses_unix_and_abstract() {
        let addrs = parse_dbus_session_addresses(
            "tcp:host=127.0.0.1,port=1234;unix:path=/run/user/1000/bus%20dir/sock;unix:abstract=/tmp/dbus-abc",
        );
        assert_eq!(
            addrs,
            vec![
                DbusUnixTarget::Path("/run/user/1000/bus dir/sock".to_owned()),
                DbusUnixTarget::Abstract(b"/tmp/dbus-abc".to_vec()),
            ]
        );
        assert!(parse_dbus_session_addresses("tcp:host=localhost,port=9999").is_empty());
    }

    #[test]
    fn miri_dbus_message_encode_decode_round_trip() {
        let mut w = DbusWriter::new();
        w.write_string("default").unwrap_or_else(|e| panic!("{e}"));
        let body = w.into_vec();
        let Ok(frame) = encode_dbus_method_call(
            7,
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
            "ReadAlias",
            "s",
            &body,
        ) else {
            panic!("encode_dbus_method_call must succeed");
        };
        let Ok(decoded) = decode_dbus_message(&frame) else {
            panic!("decode_dbus_message must succeed");
        };
        assert_eq!(decoded.msg_type, MSG_TYPE_METHOD_CALL);
        assert_eq!(decoded.serial, 7);
        assert_eq!(decoded.body_sig, "s");
        assert_eq!(decoded.body, body);
        assert!(decode_dbus_message(frame.get(..8).unwrap_or(&[])).is_err());
    }

    /// Used by the Linux mock Secret Service test in `tests/` as well as unit tests.
    #[test]
    fn miri_uid_hex_encoding_matches_dbus_external() {
        assert_eq!(encode_uid_external_hex(1000), "31303030");
        assert_eq!(encode_uid_external_hex(0), "30");
    }

    #[test]
    fn miri_dbus_variant_nesting_depth_is_bounded_at_max_depth() {
        fn build_nested_variant(depth: usize) -> Vec<u8> {
            let mut w = DbusWriter::new();
            for _ in 0..depth {
                w.write_signature("v").unwrap_or_else(|e| panic!("{e}"));
            }
            w.write_signature("u").unwrap_or_else(|e| panic!("{e}"));
            w.write_u32(42);
            w.into_vec()
        }

        // Exactly `MAX_DBUS_VARIANT_DEPTH` nested `"v"` wrappers must decode cleanly.
        let at_limit = build_nested_variant(MAX_DBUS_VARIANT_DEPTH);
        let mut r_ok = DbusReader::new(&at_limit, Endian::Little);
        let val = r_ok
            .read_variant()
            .unwrap_or_else(|e| panic!("depth {MAX_DBUS_VARIANT_DEPTH} should decode: {e}"));
        let mut cur = &val;
        for _ in 0..MAX_DBUS_VARIANT_DEPTH {
            let DbusValue::Variant(inner) = cur else {
                panic!("expected nested Variant");
            };
            cur = inner;
        }
        assert_eq!(cur, &DbusValue::Uint32(42));

        // Exceeding `MAX_DBUS_VARIANT_DEPTH` via `read_variant` or `read_by_sig("v")` must fail
        // with `KeystoreError::InvalidData` instead of recursing unboundedly.
        for bad_depth in [MAX_DBUS_VARIANT_DEPTH.saturating_add(1), 64] {
            let too_deep = build_nested_variant(bad_depth);
            let mut r_bad = DbusReader::new(&too_deep, Endian::Little);
            assert!(
                matches!(r_bad.read_variant(), Err(KeystoreError::InvalidData(_))),
                "depth {bad_depth} must be rejected with InvalidData"
            );
            let mut r_sig = DbusReader::new(&too_deep, Endian::Little);
            assert!(
                matches!(r_sig.read_by_sig("v"), Err(KeystoreError::InvalidData(_))),
                "read_by_sig('v') at depth {bad_depth} must be rejected with InvalidData"
            );
        }

        // Also ensure header-field decoding in `decode_dbus_message` rejects excessive nesting.
        let bad_hdr_payload = build_nested_variant(MAX_DBUS_VARIANT_DEPTH.saturating_add(2));
        let mut fields = DbusWriter::new();
        fields.pad_to(8);
        fields.write_u8(HDR_ERROR_NAME);
        fields.buf.extend_from_slice(&bad_hdr_payload);
        let fields_bytes = fields.into_vec();
        let mut frame = DbusWriter::new();
        frame.write_u8(b'l');
        frame.write_u8(MSG_TYPE_METHOD_CALL);
        frame.write_u8(0);
        frame.write_u8(DBUS_PROTOCOL_VERSION);
        frame.write_u32(0);
        frame.write_u32(1);
        frame
            .write_bytes_array(&fields_bytes)
            .unwrap_or_else(|e| panic!("{e}"));
        frame.pad_to(8);
        let raw_frame = frame.into_vec();
        assert!(matches!(
            decode_dbus_message(&raw_frame),
            Err(KeystoreError::InvalidData(_))
        ));
    }

    #[test]
    fn miri_dbus_method_call_and_writer_zeroize_wire_buffers_on_write_error() {
        struct FailingStream;
        impl Read for FailingStream {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                ))
            }
        }
        impl Write for FailingStream {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut writer = DbusWriter::new();
        writer
            .write_secret_struct(
                "/org/freedesktop/secrets/session/s1",
                &[],
                b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "text/plain",
            )
            .unwrap_or_else(|e| panic!("{e}"));
        let body: Zeroizing<Vec<u8>> = writer.into_zeroizing_vec();
        let encoded: Zeroizing<Vec<u8>> = encode_dbus_method_call(
            1,
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Collection",
            "CreateItem",
            "(oayays)",
            &body,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(encoded.windows(16).any(|w| w == b"0123456789abcdef"));

        let mut client = DbusClient {
            stream: FailingStream,
            next_serial: 1,
        };
        let err = client.call(
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Collection",
            "CreateItem",
            "(oayays)",
            &body,
        );
        assert!(matches!(err, Err(KeystoreError::Unavailable(_))));
    }

    #[cfg(all(target_os = "linux", not(miri)))]
    mod linux_mock_secret_service {
        use std::os::unix::net::UnixStream;
        use std::sync::{Arc, Mutex};

        use super::*;

        #[derive(Clone, Copy)]
        enum MockBehavior {
            UnlockedRoundTrip,
            LockedCollection,
            PromptRequired,
        }

        fn encode_reply(reply_serial: u32, body_sig: &str, body: &[u8]) -> Vec<u8> {
            let body_len = u32::try_from(body.len()).unwrap_or(0);
            let mut fields = DbusWriter::new();
            fields.pad_to(8);
            fields.write_u8(HDR_REPLY_SERIAL);
            fields
                .write_variant(&DbusValue::Uint32(reply_serial))
                .unwrap_or_else(|e| panic!("{e}"));
            if !body_sig.is_empty() {
                fields.pad_to(8);
                fields.write_u8(HDR_SIGNATURE);
                fields
                    .write_variant(&DbusValue::Signature(body_sig.to_owned()))
                    .unwrap_or_else(|e| panic!("{e}"));
            }
            let mut frame = DbusWriter::new();
            frame.write_u8(b'l');
            frame.write_u8(MSG_TYPE_METHOD_RETURN);
            frame.write_u8(0);
            frame.write_u8(DBUS_PROTOCOL_VERSION);
            frame.write_u32(body_len);
            frame.write_u32(reply_serial.saturating_add(100));
            frame
                .write_bytes_array(&fields.into_vec())
                .unwrap_or_else(|e| panic!("{e}"));
            frame.pad_to(8);
            let mut bytes = frame.into_vec();
            bytes.extend_from_slice(body);
            bytes
        }

        fn spawn_mock_daemon(
            mut server: UnixStream,
            behavior: MockBehavior,
            stored_secret: Arc<Mutex<Option<Vec<u8>>>>,
        ) -> std::thread::JoinHandle<()> {
            std::thread::spawn(move || {
                // Read `\0AUTH EXTERNAL ...\r\n`
                let mut buf = Vec::new();
                let mut byte = [0_u8; 1];
                while !buf.ends_with(b"\r\n") {
                    if server.read_exact(&mut byte).is_err() {
                        return;
                    }
                    let [b] = byte;
                    buf.push(b);
                }
                let _ = server.write_all(b"OK deadbeef\r\n");
                let _ = server.flush();
                buf.clear();
                while !buf.ends_with(b"\r\n") {
                    if server.read_exact(&mut byte).is_err() {
                        return;
                    }
                    let [b] = byte;
                    buf.push(b);
                }

                while let Ok(raw) = read_dbus_frame(&mut server) {
                    let Ok(msg) = decode_dbus_message(&raw) else {
                        break;
                    };
                    let mut r = DbusReader::new(&raw, msg.endian);
                    r.pos = 16;
                    let hdr_len = raw
                        .get(12..16)
                        .and_then(|s| <[u8; 4]>::try_from(s).ok())
                        .map(u32::from_le_bytes)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(0);
                    let hdr_end = 16_usize.saturating_add(hdr_len);
                    let mut member = String::new();
                    while r.pos < hdr_end {
                        if r.align(8).is_err() || r.pos >= hdr_end {
                            break;
                        }
                        let Ok(code) = r.read_u8() else {
                            break;
                        };
                        let Ok(val) = r.read_variant() else {
                            break;
                        };
                        if code == HDR_MEMBER
                            && let DbusValue::String(m) = val
                        {
                            member = m;
                        }
                    }

                    let mut w = DbusWriter::new();
                    let (sig, body) = match member.as_str() {
                        "Hello" => {
                            w.write_string(":1.42").unwrap_or_else(|e| panic!("{e}"));
                            ("s", w.into_vec())
                        }
                        "ReadAlias" => {
                            w.write_string("/org/freedesktop/secrets/collection/login")
                                .unwrap_or_else(|e| panic!("{e}"));
                            ("o", w.into_vec())
                        }
                        "Get" => {
                            let locked = matches!(behavior, MockBehavior::LockedCollection);
                            w.write_variant(&DbusValue::Bool(locked))
                                .unwrap_or_else(|e| panic!("{e}"));
                            ("v", w.into_vec())
                        }
                        "OpenSession" => {
                            w.write_variant(&DbusValue::String(String::new()))
                                .unwrap_or_else(|e| panic!("{e}"));
                            w.write_string("/org/freedesktop/secrets/session/s1")
                                .unwrap_or_else(|e| panic!("{e}"));
                            ("vo", w.into_vec())
                        }
                        "SearchItems" => {
                            let has_item = stored_secret
                                .lock()
                                .unwrap_or_else(|e| panic!("{e}"))
                                .is_some();
                            let mut items = DbusWriter::new();
                            if has_item {
                                items
                                    .write_string("/org/freedesktop/secrets/collection/login/item1")
                                    .unwrap_or_else(|e| panic!("{e}"));
                            }
                            let item_bytes = items.into_vec();
                            w.write_bytes_array(&item_bytes)
                                .unwrap_or_else(|e| panic!("{e}"));
                            ("ao", w.into_vec())
                        }
                        "CreateItem" => {
                            // Parse `(a{sv}(oayays)b)` skipping the `a{sv}` dict length.
                            let mut br = DbusReader::new(&msg.body, msg.endian);
                            let dict_len = usize::try_from(br.read_u32().unwrap_or(0)).unwrap_or(0);
                            let _ = br.align(8);
                            br.pos = br.pos.saturating_add(dict_len);
                            let Ok(DbusValue::SecretStruct { value, .. }) =
                                br.read_by_sig("(oayays)")
                            else {
                                break;
                            };
                            if matches!(behavior, MockBehavior::PromptRequired) {
                                w.write_string("/").unwrap_or_else(|e| panic!("{e}"));
                                w.write_string("/org/freedesktop/secrets/prompt/p1")
                                    .unwrap_or_else(|e| panic!("{e}"));
                            } else {
                                *stored_secret.lock().unwrap_or_else(|e| panic!("{e}")) =
                                    Some(value);
                                w.write_string("/org/freedesktop/secrets/collection/login/item1")
                                    .unwrap_or_else(|e| panic!("{e}"));
                                w.write_string("/").unwrap_or_else(|e| panic!("{e}"));
                            }
                            ("oo", w.into_vec())
                        }
                        "GetSecret" => {
                            let secret = stored_secret
                                .lock()
                                .unwrap_or_else(|e| panic!("{e}"))
                                .clone()
                                .unwrap_or_default();
                            w.write_secret_struct(
                                "/org/freedesktop/secrets/session/s1",
                                &[],
                                &secret,
                                "text/plain; charset=utf8",
                            )
                            .unwrap_or_else(|e| panic!("{e}"));
                            ("(oayays)", w.into_vec())
                        }
                        "Close" => ("", Vec::new()),
                        _ => ("", Vec::new()),
                    };
                    let reply = encode_reply(msg.serial, sig, &body);
                    if server.write_all(&reply).is_err() || server.flush().is_err() {
                        break;
                    }
                }
            })
        }

        #[test]
        fn linux_mock_secret_service_create_fetch_and_fail_closed_when_locked_or_prompted() {
            let secret_slot = Arc::new(Mutex::new(None));

            // 1. Unlocked collection creates KEK and fetches the identical KEK on second call.
            let (c1, s1) = UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
            let h1 = spawn_mock_daemon(
                s1,
                MockBehavior::UnlockedRoundTrip,
                Arc::clone(&secret_slot),
            );
            let kek1 = fetch_or_create_kek_on_stream(c1, 1000, true)
                .unwrap_or_else(|e| panic!("first fetch_or_create_kek failed: {e}"));
            let _ = h1.join();

            let (c2, s2) = UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
            let h2 = spawn_mock_daemon(
                s2,
                MockBehavior::UnlockedRoundTrip,
                Arc::clone(&secret_slot),
            );
            let kek2 = fetch_or_create_kek_on_stream(c2, 1000, false)
                .unwrap_or_else(|e| panic!("second fetch failed: {e}"));
            let _ = h2.join();
            assert_eq!(*kek1, *kek2);

            let wrapped = crate::keystore::seal_with_kek(&kek1, "diskrete.vault.v1", b"secret-key")
                .unwrap_or_else(|e| panic!("{e}"));
            let unwrapped = crate::keystore::open_with_kek(&kek2, "diskrete.vault.v1", &wrapped)
                .unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(unwrapped, b"secret-key");

            // 2. Locked collection must return `Unavailable` without triggering Unlock.
            let (c3, s3) = UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
            let h3 =
                spawn_mock_daemon(s3, MockBehavior::LockedCollection, Arc::clone(&secret_slot));
            assert!(matches!(
                probe_secret_service_on_stream(c3, 1000),
                Err(KeystoreError::Unavailable(_))
            ));
            let _ = h3.join();

            // 3. Prompt-required response must return `Unavailable` without dismissing/launching GUI.
            let empty_slot = Arc::new(Mutex::new(None));
            let (c4, s4) = UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
            let h4 = spawn_mock_daemon(s4, MockBehavior::PromptRequired, empty_slot);
            assert!(matches!(
                fetch_or_create_kek_on_stream(c4, 1000, true),
                Err(KeystoreError::Unavailable(_))
            ));
            let _ = h4.join();
        }
    }
}
