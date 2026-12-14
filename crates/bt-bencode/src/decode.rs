//! Zero-copy iterative flat-token bencode decoder.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use crate::{BencodeError, BencodeValue, DecodeLimits, DecodeMode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenKind {
    Int { value: i64 },
    Bytes { data_start: usize, data_len: usize },
    List { end_token: usize },
    Dict { end_token: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Token {
    start_byte: usize,
    end_byte: usize,
    kind: TokenKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ContainerKind<'a> {
    List,
    Dict {
        expect_key: bool,
        prev_key: Option<(usize, usize)>,
        seen_keys: Option<BTreeSet<&'a [u8]>>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ContainerFrame<'a> {
    token_idx: usize,
    kind: ContainerKind<'a>,
}

/// Decoded zero-copy flat-token bencode document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BencodeDoc<'a> {
    input: &'a [u8],
    tokens: Vec<Token>,
    unsorted_keys: bool,
    duplicate_keys: bool,
}

/// High-level bencode value kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BencodeKind {
    Int,
    Bytes,
    List,
    Dict,
}

/// Borrowed reference to a node inside a [`BencodeDoc`].
#[derive(Clone, Copy, Debug)]
pub struct BencodeRef<'a, 'doc> {
    doc: &'doc BencodeDoc<'a>,
    idx: usize,
}

/// Borrowed view over a bencode list.
#[derive(Clone, Copy, Debug)]
pub struct BencodeList<'a, 'doc> {
    doc: &'doc BencodeDoc<'a>,
    first_child: usize,
    end_token: usize,
}

/// Iterator over elements of a [`BencodeList`].
#[derive(Clone, Debug)]
pub struct BencodeListIter<'a, 'doc> {
    doc: &'doc BencodeDoc<'a>,
    cursor: usize,
    end_token: usize,
}

/// Borrowed view over a bencode dictionary.
#[derive(Clone, Copy, Debug)]
pub struct BencodeDict<'a, 'doc> {
    doc: &'doc BencodeDoc<'a>,
    first_child: usize,
    end_token: usize,
}

/// Iterator over `(key_bytes, value)` entries of a [`BencodeDict`].
#[derive(Clone, Debug)]
pub struct BencodeDictIter<'a, 'doc> {
    doc: &'doc BencodeDoc<'a>,
    cursor: usize,
    end_token: usize,
}

/// Decodes a complete bencode document, rejecting any trailing bytes after the root value.
pub fn decode(
    input: &[u8],
    mode: DecodeMode,
    limits: DecodeLimits,
) -> Result<BencodeDoc<'_>, BencodeError> {
    let (doc, consumed) = decode_prefix(input, mode, limits)?;
    if consumed != input.len() {
        return Err(BencodeError::TrailingBytes);
    }
    Ok(doc)
}

/// Decodes a single root bencode value from the start of `input`, returning `(doc, bytes_consumed)`.
pub fn decode_prefix(
    input: &[u8],
    mode: DecodeMode,
    limits: DecodeLimits,
) -> Result<(BencodeDoc<'_>, usize), BencodeError> {
    if input.len() > limits.max_bytes {
        return Err(BencodeError::InputTooLarge {
            limit: limits.max_bytes,
        });
    }
    if input.is_empty() {
        return Err(BencodeError::UnexpectedEof);
    }

    let mut tokens: Vec<Token> = Vec::new();
    let mut stack: Vec<ContainerFrame> = Vec::new();
    let mut pos: usize = 0;
    let mut root_done = false;
    let mut unsorted_keys = false;
    let mut duplicate_keys = false;

    while let Some(&b) = input.get(pos) {
        let expecting_dict_key = matches!(
            stack.last(),
            Some(ContainerFrame {
                kind: ContainerKind::Dict {
                    expect_key: true,
                    ..
                },
                ..
            })
        );

        if expecting_dict_key {
            if b == b'e' {
                pos = close_container(&mut stack, &mut tokens, pos)?;
                if stack.is_empty() {
                    root_done = true;
                    break;
                }
                continue;
            }
            if !b.is_ascii_digit() {
                return Err(BencodeError::InvalidSyntax { offset: pos });
            }
            ensure_token_capacity(&tokens, limits)?;
            let (data_start, data_len, next_pos) = parse_bytes_header_and_advance(input, pos)?;
            let curr_key_token_idx = tokens.len();
            tokens.push(Token {
                start_byte: pos,
                end_byte: next_pos,
                kind: TokenKind::Bytes {
                    data_start,
                    data_len,
                },
            });
            pos = next_pos;

            let data_end = data_start
                .checked_add(data_len)
                .ok_or(BencodeError::IntegerOverflow)?;
            let curr_key_span = (data_start, data_end);
            let curr_key = input
                .get(data_start..data_end)
                .ok_or(BencodeError::UnexpectedEof)?;

            if let Some(ContainerFrame {
                token_idx: dict_token_idx,
                kind:
                    ContainerKind::Dict {
                        expect_key,
                        prev_key,
                        seen_keys,
                    },
            }) = stack.last_mut()
            {
                let dict_tok = *dict_token_idx;
                if let Some((prev_start, prev_end)) = *prev_key {
                    let prev_slice = input
                        .get(prev_start..prev_end)
                        .ok_or(BencodeError::InvalidSyntax { offset: pos })?;
                    match curr_key.cmp(prev_slice) {
                        Ordering::Less => {
                            unsorted_keys = true;
                            if mode == DecodeMode::StrictCanonical {
                                return Err(BencodeError::UnsortedDictKeys);
                            }
                            if seen_keys.is_none() {
                                *seen_keys = Some(backfill_dict_keys(
                                    input,
                                    &tokens,
                                    dict_tok,
                                    curr_key_token_idx,
                                ));
                            }
                        }
                        Ordering::Equal => {
                            duplicate_keys = true;
                            if mode == DecodeMode::StrictCanonical {
                                return Err(BencodeError::DuplicateDictKey);
                            }
                        }
                        Ordering::Greater => {}
                    }
                }
                if let Some(set) = seen_keys
                    && !set.insert(curr_key)
                {
                    duplicate_keys = true;
                }
                *prev_key = Some(curr_key_span);
                *expect_key = false;
            }
            continue;
        }

        if b == b'e' {
            match stack.last() {
                None => return Err(BencodeError::InvalidSyntax { offset: pos }),
                Some(ContainerFrame {
                    kind: ContainerKind::Dict { .. },
                    ..
                }) => {
                    // `expect_key` was false -> missing value for previous dict key.
                    return Err(BencodeError::InvalidSyntax { offset: pos });
                }
                Some(ContainerFrame {
                    kind: ContainerKind::List,
                    ..
                }) => {
                    pos = close_container(&mut stack, &mut tokens, pos)?;
                    if stack.is_empty() {
                        root_done = true;
                        break;
                    }
                }
            }
            continue;
        }

        if b == b'l' || b == b'd' {
            ensure_token_capacity(&tokens, limits)?;
            if stack.len() >= limits.max_depth {
                return Err(BencodeError::DepthLimitExceeded {
                    limit: limits.max_depth,
                });
            }
            let token_idx = tokens.len();
            let kind = if b == b'l' {
                TokenKind::List { end_token: 0 }
            } else {
                TokenKind::Dict { end_token: 0 }
            };
            tokens.push(Token {
                start_byte: pos,
                end_byte: pos,
                kind,
            });
            let frame_kind = if b == b'l' {
                ContainerKind::List
            } else {
                ContainerKind::Dict {
                    expect_key: true,
                    prev_key: None,
                    seen_keys: None,
                }
            };
            stack.push(ContainerFrame {
                token_idx,
                kind: frame_kind,
            });
            pos = pos.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
            continue;
        }

        if b == b'i' {
            ensure_token_capacity(&tokens, limits)?;
            let (value, next_pos) = parse_integer(input, pos)?;
            tokens.push(Token {
                start_byte: pos,
                end_byte: next_pos,
                kind: TokenKind::Int { value },
            });
            pos = next_pos;
            mark_parent_value_done(&mut stack);
            if stack.is_empty() {
                root_done = true;
                break;
            }
            continue;
        }

        if b.is_ascii_digit() {
            ensure_token_capacity(&tokens, limits)?;
            let (data_start, data_len, next_pos) = parse_bytes_header_and_advance(input, pos)?;
            tokens.push(Token {
                start_byte: pos,
                end_byte: next_pos,
                kind: TokenKind::Bytes {
                    data_start,
                    data_len,
                },
            });
            pos = next_pos;
            mark_parent_value_done(&mut stack);
            if stack.is_empty() {
                root_done = true;
                break;
            }
            continue;
        }

        return Err(BencodeError::InvalidSyntax { offset: pos });
    }

    if !root_done || !stack.is_empty() || tokens.is_empty() {
        return Err(BencodeError::UnexpectedEof);
    }

    Ok((
        BencodeDoc {
            input,
            tokens,
            unsorted_keys,
            duplicate_keys,
        },
        pos,
    ))
}

fn backfill_dict_keys<'a>(
    input: &'a [u8],
    tokens: &[Token],
    dict_token_idx: usize,
    limit_token_idx: usize,
) -> BTreeSet<&'a [u8]> {
    let mut seen = BTreeSet::new();
    let mut cursor = dict_token_idx.saturating_add(1);
    while cursor < limit_token_idx {
        let Some(key_tok) = tokens.get(cursor) else {
            break;
        };
        if let TokenKind::Bytes {
            data_start,
            data_len,
        } = key_tok.kind
            && let Some(end) = data_start.checked_add(data_len)
            && let Some(key_slice) = input.get(data_start..end)
        {
            seen.insert(key_slice);
        }
        let val_idx = cursor.saturating_add(1);
        cursor = match tokens.get(val_idx).map(|t| t.kind) {
            Some(TokenKind::List { end_token } | TokenKind::Dict { end_token }) => end_token,
            Some(_) => val_idx.saturating_add(1),
            None => break,
        };
    }
    seen
}

fn ensure_token_capacity(tokens: &[Token], limits: DecodeLimits) -> Result<(), BencodeError> {
    if tokens.len() >= limits.max_tokens {
        return Err(BencodeError::TokenLimitExceeded {
            limit: limits.max_tokens,
        });
    }
    Ok(())
}

fn mark_parent_value_done(stack: &mut [ContainerFrame<'_>]) {
    if let Some(ContainerFrame {
        kind: ContainerKind::Dict { expect_key, .. },
        ..
    }) = stack.last_mut()
    {
        *expect_key = true;
    }
}

fn close_container(
    stack: &mut Vec<ContainerFrame<'_>>,
    tokens: &mut [Token],
    pos: usize,
) -> Result<usize, BencodeError> {
    let frame = stack
        .pop()
        .ok_or(BencodeError::InvalidSyntax { offset: pos })?;
    let next_pos = pos.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
    let end_token = tokens.len();
    let tok = tokens
        .get_mut(frame.token_idx)
        .ok_or(BencodeError::InvalidSyntax { offset: pos })?;
    tok.end_byte = next_pos;
    match &mut tok.kind {
        TokenKind::List { end_token: end } | TokenKind::Dict { end_token: end } => {
            *end = end_token;
        }
        TokenKind::Int { .. } | TokenKind::Bytes { .. } => {
            return Err(BencodeError::InvalidSyntax { offset: pos });
        }
    }
    mark_parent_value_done(stack);
    Ok(next_pos)
}

fn parse_integer(input: &[u8], pos: usize) -> Result<(i64, usize), BencodeError> {
    let mut p = pos.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
    let &first = input.get(p).ok_or(BencodeError::UnexpectedEof)?;

    let is_neg = if first == b'-' {
        p = p.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
        let &after_minus = input.get(p).ok_or(BencodeError::UnexpectedEof)?;
        if after_minus == b'e' {
            return Err(BencodeError::InvalidSyntax { offset: pos });
        }
        if after_minus == b'0' {
            let p_next = p.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
            let &after_zero = input.get(p_next).ok_or(BencodeError::UnexpectedEof)?;
            if after_zero == b'e' || after_zero.is_ascii_digit() {
                return Err(BencodeError::NonCanonicalInteger);
            }
            return Err(BencodeError::InvalidSyntax { offset: p_next });
        }
        if !after_minus.is_ascii_digit() {
            return Err(BencodeError::InvalidSyntax { offset: p });
        }
        true
    } else if first == b'e' {
        return Err(BencodeError::InvalidSyntax { offset: pos });
    } else if first == b'0' {
        let p_next = p.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
        let &after_zero = input.get(p_next).ok_or(BencodeError::UnexpectedEof)?;
        if after_zero == b'e' {
            let next_pos = p_next.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
            return Ok((0, next_pos));
        }
        if after_zero.is_ascii_digit() {
            return Err(BencodeError::NonCanonicalInteger);
        }
        return Err(BencodeError::InvalidSyntax { offset: p_next });
    } else if !first.is_ascii_digit() {
        return Err(BencodeError::InvalidSyntax { offset: p });
    } else {
        false
    };

    let mut acc: i64 = 0;
    let mut overflow = false;
    let mut has_digit = false;

    loop {
        let &byte = input.get(p).ok_or(BencodeError::UnexpectedEof)?;
        if byte == b'e' {
            if !has_digit {
                return Err(BencodeError::InvalidSyntax { offset: p });
            }
            if overflow {
                return Err(BencodeError::IntegerOverflow);
            }
            let val = if is_neg {
                acc
            } else {
                acc.checked_neg().ok_or(BencodeError::IntegerOverflow)?
            };
            let next_pos = p.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
            return Ok((val, next_pos));
        }
        if !byte.is_ascii_digit() {
            return Err(BencodeError::InvalidSyntax { offset: p });
        }
        has_digit = true;
        if !overflow {
            let digit = i64::from(byte.saturating_sub(b'0'));
            match acc.checked_mul(10).and_then(|v| v.checked_sub(digit)) {
                Some(next) => acc = next,
                None => overflow = true,
            }
        }
        p = p.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
    }
}

fn parse_bytes_header_and_advance(
    input: &[u8],
    pos: usize,
) -> Result<(usize, usize, usize), BencodeError> {
    let &first = input.get(pos).ok_or(BencodeError::UnexpectedEof)?;
    if first == b'0' {
        let p_colon = pos.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
        let &after_zero = input.get(p_colon).ok_or(BencodeError::UnexpectedEof)?;
        if after_zero == b':' {
            let data_start = p_colon
                .checked_add(1)
                .ok_or(BencodeError::IntegerOverflow)?;
            return Ok((data_start, 0, data_start));
        }
        if after_zero.is_ascii_digit() {
            return Err(BencodeError::NonCanonicalStringLength);
        }
        return Err(BencodeError::InvalidSyntax { offset: p_colon });
    }

    let mut p = pos;
    let mut len: usize = 0;
    let mut overflow = false;

    loop {
        let &byte = input.get(p).ok_or(BencodeError::UnexpectedEof)?;
        if byte == b':' {
            if overflow {
                return Err(BencodeError::IntegerOverflow);
            }
            let max_allowed_len = usize::try_from(i64::MAX).unwrap_or(usize::MAX);
            if len > max_allowed_len {
                return Err(BencodeError::IntegerOverflow);
            }
            let data_start = p.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
            let end_pos = data_start
                .checked_add(len)
                .ok_or(BencodeError::IntegerOverflow)?;
            if end_pos > input.len() {
                return Err(BencodeError::UnexpectedEof);
            }
            return Ok((data_start, len, end_pos));
        }
        if !byte.is_ascii_digit() {
            return Err(BencodeError::InvalidSyntax { offset: p });
        }
        if !overflow {
            let digit = usize::from(byte.saturating_sub(b'0'));
            match len.checked_mul(10).and_then(|v| v.checked_add(digit)) {
                Some(next) => len = next,
                None => overflow = true,
            }
        }
        p = p.checked_add(1).ok_or(BencodeError::IntegerOverflow)?;
    }
}

impl<'a> BencodeDoc<'a> {
    /// Returns the root value reference of this decoded document.
    #[must_use]
    pub fn root(&self) -> BencodeRef<'a, '_> {
        BencodeRef { doc: self, idx: 0 }
    }

    /// Returns the full original input slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.input
    }

    /// Returns the total flat token count parsed in this document.
    #[must_use]
    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }

    /// Returns `true` if no unsorted or duplicate dictionary keys were observed.
    #[must_use]
    pub const fn is_canonical(&self) -> bool {
        !self.unsorted_keys && !self.duplicate_keys
    }

    /// Returns `true` if any dictionary had unsorted keys (possible in [`DecodeMode::LenientV1`]).
    #[must_use]
    pub const fn has_unsorted_keys(&self) -> bool {
        self.unsorted_keys
    }

    /// Returns `true` if any dictionary had duplicate keys (possible in [`DecodeMode::LenientV1`]).
    #[must_use]
    pub const fn has_duplicate_keys(&self) -> bool {
        self.duplicate_keys
    }

    fn token(&self, idx: usize) -> Option<&Token> {
        self.tokens.get(idx)
    }

    fn next_sibling(&self, idx: usize) -> usize {
        match self.token(idx) {
            Some(Token {
                kind: TokenKind::List { end_token } | TokenKind::Dict { end_token },
                ..
            }) => *end_token,
            Some(_) => idx.saturating_add(1),
            None => self.tokens.len(),
        }
    }
}

impl<'a, 'doc> BencodeRef<'a, 'doc> {
    /// Returns the exact raw byte slice in the original input buffer covering this node
    /// (for example `d...e` for a dictionary such as `info`).
    #[must_use]
    pub fn data_section(&self) -> &'a [u8] {
        let Some(tok) = self.doc.token(self.idx) else {
            return &[];
        };
        self.doc
            .input
            .get(tok.start_byte..tok.end_byte)
            .unwrap_or(&[])
    }

    /// Returns the byte offset span `start..end` of this value in the original input.
    #[must_use]
    pub fn span(&self) -> Range<usize> {
        match self.doc.token(self.idx) {
            Some(tok) => tok.start_byte..tok.end_byte,
            None => 0..0,
        }
    }

    /// Returns the value kind of this node.
    #[must_use]
    pub fn kind(&self) -> BencodeKind {
        match self.doc.token(self.idx).map(|t| t.kind) {
            Some(TokenKind::Int { .. }) => BencodeKind::Int,
            Some(TokenKind::Bytes { .. }) | None => BencodeKind::Bytes,
            Some(TokenKind::List { .. }) => BencodeKind::List,
            Some(TokenKind::Dict { .. }) => BencodeKind::Dict,
        }
    }

    /// Extracts an `i64` if this node is an integer.
    #[must_use]
    pub fn as_int(&self) -> Option<i64> {
        match self.doc.token(self.idx).map(|t| t.kind) {
            Some(TokenKind::Int { value }) => Some(value),
            _ => None,
        }
    }

    /// Extracts raw byte-string payload if this node is a byte string.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match self.doc.token(self.idx).map(|t| t.kind) {
            Some(TokenKind::Bytes {
                data_start,
                data_len,
            }) => {
                let end = data_start.checked_add(data_len)?;
                self.doc.input.get(data_start..end)
            }
            _ => None,
        }
    }

    /// Extracts a UTF-8 string slice if this node is a valid UTF-8 byte string.
    #[must_use]
    pub fn as_str(&self) -> Option<&'a str> {
        let bytes = self.as_bytes()?;
        core::str::from_utf8(bytes).ok()
    }

    /// Returns a list view if this node is a bencode list.
    #[must_use]
    pub fn as_list(&self) -> Option<BencodeList<'a, 'doc>> {
        match self.doc.token(self.idx).map(|t| t.kind) {
            Some(TokenKind::List { end_token }) => Some(BencodeList {
                doc: self.doc,
                first_child: self.idx.saturating_add(1),
                end_token,
            }),
            _ => None,
        }
    }

    /// Returns a dictionary view if this node is a bencode dictionary.
    #[must_use]
    pub fn as_dict(&self) -> Option<BencodeDict<'a, 'doc>> {
        match self.doc.token(self.idx).map(|t| t.kind) {
            Some(TokenKind::Dict { end_token }) => Some(BencodeDict {
                doc: self.doc,
                first_child: self.idx.saturating_add(1),
                end_token,
            }),
            _ => None,
        }
    }

    /// Iteratively validates that this subtree obeys strict canonical ordering and uniqueness.
    pub fn validate_strict_canonical(&self) -> Result<(), BencodeError> {
        let raw = self.data_section();
        let limits = DecodeLimits {
            max_depth: usize::MAX,
            max_tokens: self.doc.tokens.len().saturating_add(1),
            max_bytes: raw.len(),
        };
        let _ = decode(raw, DecodeMode::StrictCanonical, limits)?;
        Ok(())
    }

    /// Converts this zero-copy subtree into an owned [`BencodeValue`] iteratively without recursion.
    #[must_use]
    pub fn to_owned_value(&self) -> BencodeValue {
        to_owned_iterative(self.doc, self.idx)
    }
}

fn to_owned_iterative(doc: &BencodeDoc<'_>, root_idx: usize) -> BencodeValue {
    enum ActiveContainer<'a> {
        List {
            items: Vec<BencodeValue>,
        },
        Dict {
            map: BTreeMap<Vec<u8>, BencodeValue>,
            pending_key: Option<&'a [u8]>,
        },
    }

    enum Step<'a> {
        Visit(usize),
        SetKey(&'a [u8]),
        CloseContainer,
    }

    let mut stack: Vec<ActiveContainer<'_>> = Vec::new();
    let mut work: Vec<Step<'_>> = vec![Step::Visit(root_idx)];
    let mut root_val: Option<BencodeValue> = None;

    let attach = |val: BencodeValue,
                  stack: &mut [ActiveContainer<'_>],
                  root_val: &mut Option<BencodeValue>| {
        match stack.last_mut() {
            Some(ActiveContainer::List { items }) => items.push(val),
            Some(ActiveContainer::Dict { map, pending_key }) => {
                if let Some(k) = pending_key.take() {
                    map.entry(k.to_vec()).or_insert(val);
                }
            }
            None => *root_val = Some(val),
        }
    };

    while let Some(step) = work.pop() {
        match step {
            Step::SetKey(k) => {
                if let Some(ActiveContainer::Dict { pending_key, .. }) = stack.last_mut() {
                    *pending_key = Some(k);
                }
            }
            Step::CloseContainer => {
                if let Some(done) = stack.pop() {
                    let val = match done {
                        ActiveContainer::List { items } => BencodeValue::List(items),
                        ActiveContainer::Dict { map, .. } => BencodeValue::Dict(map),
                    };
                    attach(val, &mut stack, &mut root_val);
                }
            }
            Step::Visit(idx) => {
                let Some(tok) = doc.token(idx) else {
                    attach(BencodeValue::Bytes(Vec::new()), &mut stack, &mut root_val);
                    continue;
                };
                match tok.kind {
                    TokenKind::Int { value } => {
                        attach(BencodeValue::Int(value), &mut stack, &mut root_val);
                    }
                    TokenKind::Bytes {
                        data_start,
                        data_len,
                    } => {
                        let bytes = data_start
                            .checked_add(data_len)
                            .and_then(|end| doc.input.get(data_start..end))
                            .unwrap_or(&[]);
                        attach(
                            BencodeValue::Bytes(bytes.to_vec()),
                            &mut stack,
                            &mut root_val,
                        );
                    }
                    TokenKind::List { end_token } => {
                        stack.push(ActiveContainer::List { items: Vec::new() });
                        work.push(Step::CloseContainer);
                        let mut children = Vec::new();
                        let mut cur = idx.saturating_add(1);
                        while cur < end_token {
                            children.push(cur);
                            cur = doc.next_sibling(cur);
                        }
                        for child in children.into_iter().rev() {
                            work.push(Step::Visit(child));
                        }
                    }
                    TokenKind::Dict { end_token } => {
                        stack.push(ActiveContainer::Dict {
                            map: BTreeMap::new(),
                            pending_key: None,
                        });
                        work.push(Step::CloseContainer);
                        let mut entries = Vec::new();
                        let mut cur = idx.saturating_add(1);
                        while cur < end_token {
                            let key_bytes = BencodeRef { doc, idx: cur }.as_bytes().unwrap_or(&[]);
                            let val_idx = doc.next_sibling(cur);
                            if val_idx < end_token {
                                entries.push((key_bytes, val_idx));
                                cur = doc.next_sibling(val_idx);
                            } else {
                                break;
                            }
                        }
                        for (k, val_idx) in entries.into_iter().rev() {
                            work.push(Step::Visit(val_idx));
                            work.push(Step::SetKey(k));
                        }
                    }
                }
            }
        }
    }

    root_val.unwrap_or(BencodeValue::Bytes(Vec::new()))
}

impl<'a, 'doc> BencodeList<'a, 'doc> {
    /// Returns an iterator over the elements of this list.
    #[must_use]
    pub fn iter(&self) -> BencodeListIter<'a, 'doc> {
        BencodeListIter {
            doc: self.doc,
            cursor: self.first_child,
            end_token: self.end_token,
        }
    }

    /// Returns `true` if the list has zero items.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.first_child >= self.end_token
    }

    /// Counts direct items in this list in O(number of items).
    #[must_use]
    pub fn len(&self) -> usize {
        self.iter().count()
    }
}

impl<'a, 'doc> IntoIterator for BencodeList<'a, 'doc> {
    type Item = BencodeRef<'a, 'doc>;
    type IntoIter = BencodeListIter<'a, 'doc>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, 'doc> Iterator for BencodeListIter<'a, 'doc> {
    type Item = BencodeRef<'a, 'doc>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cursor >= self.end_token {
            return None;
        }
        let idx = self.cursor;
        self.cursor = self.doc.next_sibling(idx);
        Some(BencodeRef { doc: self.doc, idx })
    }
}

impl<'a, 'doc> BencodeDict<'a, 'doc> {
    /// Returns an iterator over `(key_bytes, value)` entries in wire order.
    #[must_use]
    pub fn iter(&self) -> BencodeDictIter<'a, 'doc> {
        BencodeDictIter {
            doc: self.doc,
            cursor: self.first_child,
            end_token: self.end_token,
        }
    }

    /// Returns `true` if the dictionary has zero entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.first_child >= self.end_token
    }

    /// Counts direct key-value pairs in this dictionary.
    #[must_use]
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Looks up a binary-safe key (supports embedded NUL bytes).
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<BencodeRef<'a, 'doc>> {
        self.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    /// Looks up a key and returns `Some(val)` only if it appears at most once;
    /// returns `Err(BencodeError::DuplicateDictKey)` if duplicated in lenient mode.
    pub fn get_unique(&self, key: &[u8]) -> Result<Option<BencodeRef<'a, 'doc>>, BencodeError> {
        let mut found: Option<BencodeRef<'a, 'doc>> = None;
        for (k, v) in self.iter() {
            if k == key {
                if found.is_some() {
                    return Err(BencodeError::DuplicateDictKey);
                }
                found = Some(v);
            }
        }
        Ok(found)
    }

    /// Convenience lookup for ASCII/UTF-8 string keys.
    #[must_use]
    pub fn get_str(&self, key: &str) -> Option<BencodeRef<'a, 'doc>> {
        self.get(key.as_bytes())
    }

    /// Convenience lookup returning an integer value.
    #[must_use]
    pub fn get_int(&self, key: &[u8]) -> Option<i64> {
        self.get(key).and_then(|v| v.as_int())
    }

    /// Convenience lookup returning raw byte-string payload.
    #[must_use]
    pub fn get_bytes(&self, key: &[u8]) -> Option<&'a [u8]> {
        self.get(key).and_then(|v| v.as_bytes())
    }

    /// Convenience lookup returning a UTF-8 string slice.
    #[must_use]
    pub fn get_utf8(&self, key: &[u8]) -> Option<&'a str> {
        self.get(key).and_then(|v| v.as_str())
    }

    /// Convenience lookup returning a list view.
    #[must_use]
    pub fn get_list(&self, key: &[u8]) -> Option<BencodeList<'a, 'doc>> {
        self.get(key).and_then(|v| v.as_list())
    }

    /// Convenience lookup returning a dictionary view.
    #[must_use]
    pub fn get_dict(&self, key: &[u8]) -> Option<BencodeDict<'a, 'doc>> {
        self.get(key).and_then(|v| v.as_dict())
    }
}

impl<'a, 'doc> IntoIterator for BencodeDict<'a, 'doc> {
    type Item = (&'a [u8], BencodeRef<'a, 'doc>);
    type IntoIter = BencodeDictIter<'a, 'doc>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, 'doc> Iterator for BencodeDictIter<'a, 'doc> {
    type Item = (&'a [u8], BencodeRef<'a, 'doc>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.cursor >= self.end_token {
            return None;
        }
        let key_idx = self.cursor;
        let key = BencodeRef {
            doc: self.doc,
            idx: key_idx,
        }
        .as_bytes()?;
        let val_idx = self.doc.next_sibling(key_idx);
        if val_idx >= self.end_token {
            return None;
        }
        self.cursor = self.doc.next_sibling(val_idx);
        Some((
            key,
            BencodeRef {
                doc: self.doc,
                idx: val_idx,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenient_v1_detects_non_adjacent_duplicate_dict_keys() {
        // Non-adjacent duplicate `"a"` after unsorted `"b"` inside nested and root dicts.
        let raw = b"d1:ai1e1:cd1:xi10ee1:bi2e1:ai3ee";
        let doc = match decode(raw, DecodeMode::LenientV1, DecodeLimits::default()) {
            Ok(d) => d,
            Err(e) => panic!("lenient decode failed: {e}"),
        };
        assert!(doc.has_unsorted_keys());
        assert!(doc.has_duplicate_keys());
        assert!(!doc.is_canonical());

        // Non-adjacent duplicate `"b"` when first pair was already unsorted (`b`, `a`, `b`).
        let raw2 = b"d1:bi1e1:ai2e1:bi3ee";
        let doc2 = match decode(raw2, DecodeMode::LenientV1, DecodeLimits::default()) {
            Ok(d) => d,
            Err(e) => panic!("lenient decode failed: {e}"),
        };
        assert!(doc2.has_unsorted_keys());
        assert!(doc2.has_duplicate_keys());

        // Unsorted without duplicates must NOT falsely set duplicate_keys.
        let raw3 = b"d1:bi1e1:ai2e1:ci3ee";
        let doc3 = match decode(raw3, DecodeMode::LenientV1, DecodeLimits::default()) {
            Ok(d) => d,
            Err(e) => panic!("lenient decode failed: {e}"),
        };
        assert!(doc3.has_unsorted_keys());
        assert!(!doc3.has_duplicate_keys());
    }
}
