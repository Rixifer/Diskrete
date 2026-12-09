//! Canonical iterative bencode encoder.

use std::collections::BTreeMap;
use std::io::Write;

/// Owned bencode AST value with canonically sorted dictionary keys (`BTreeMap`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BencodeValue {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<BencodeValue>),
    Dict(BTreeMap<Vec<u8>, BencodeValue>),
}

impl BencodeValue {
    /// Creates a UTF-8 byte-string [`BencodeValue`].
    #[must_use]
    pub fn from_utf8(s: &str) -> Self {
        Self::Bytes(s.as_bytes().to_vec())
    }

    /// Encodes this value into a freshly allocated canonical bencode buffer.
    #[must_use]
    pub fn to_bencode(&self) -> Vec<u8> {
        encode_value(self)
    }
}

impl From<i64> for BencodeValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<&[u8]> for BencodeValue {
    fn from(value: &[u8]) -> Self {
        Self::Bytes(value.to_vec())
    }
}

impl From<&str> for BencodeValue {
    fn from(value: &str) -> Self {
        Self::Bytes(value.as_bytes().to_vec())
    }
}

/// Encodes an `i64` in canonical bencode (`i<digits>e`) into `out`.
pub fn encode_int(value: i64, out: &mut Vec<u8>) {
    out.push(b'i');
    let _ = write!(out, "{value}");
    out.push(b'e');
}

/// Encodes a byte slice in canonical bencode (`<len>:<bytes>`) into `out`.
pub fn encode_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    let _ = write!(out, "{}:", bytes.len());
    out.extend_from_slice(bytes);
}

/// Encodes a [`BencodeValue`] iteratively (stack-safe for arbitrary nesting) into `out`.
pub fn encode_value_into(value: &BencodeValue, out: &mut Vec<u8>) {
    enum EncodeOp<'a> {
        Value(&'a BencodeValue),
        Bytes(&'a [u8]),
        EndContainer,
    }

    let mut work: Vec<EncodeOp<'_>> = vec![EncodeOp::Value(value)];

    while let Some(op) = work.pop() {
        match op {
            EncodeOp::Bytes(b) => encode_bytes(b, out),
            EncodeOp::EndContainer => out.push(b'e'),
            EncodeOp::Value(val) => match val {
                BencodeValue::Int(v) => encode_int(*v, out),
                BencodeValue::Bytes(b) => encode_bytes(b, out),
                BencodeValue::List(items) => {
                    out.push(b'l');
                    work.push(EncodeOp::EndContainer);
                    for item in items.iter().rev() {
                        work.push(EncodeOp::Value(item));
                    }
                }
                BencodeValue::Dict(map) => {
                    out.push(b'd');
                    work.push(EncodeOp::EndContainer);
                    for (k, v) in map.iter().rev() {
                        work.push(EncodeOp::Value(v));
                        work.push(EncodeOp::Bytes(k.as_slice()));
                    }
                }
            },
        }
    }
}

/// Encodes a [`BencodeValue`] into a new `Vec<u8>` in canonical bencode format.
#[must_use]
pub fn encode_value(value: &BencodeValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_value_into(value, &mut out);
    out
}

/// Encodes an arbitrary key-value iterator into a canonically sorted bencode dictionary.
pub fn encode_dict<'a, I>(entries: I, out: &mut Vec<u8>)
where
    I: IntoIterator<Item = (&'a [u8], &'a BencodeValue)>,
{
    let mut sorted: Vec<(&'a [u8], &'a BencodeValue)> = entries.into_iter().collect();
    sorted.sort_by_key(|(a, _)| *a);
    sorted.dedup_by(|(a, _), (b, _)| *a == *b);

    out.push(b'd');
    for (k, v) in sorted {
        encode_bytes(k, out);
        encode_value_into(v, out);
    }
    out.push(b'e');
}
