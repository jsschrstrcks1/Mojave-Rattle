//! Zero-copy RFC 8259 JSON parser + JavaScript/V8-exact serializer & recursive key-sorted canonical JSON.
//!
//! Unescaped JSON strings (99.9%+ of keys & values in Sophos JSONL logs) borrow `&'a str`
//! directly from the input buffer with zero heap allocation.
//!
//! Designed for byte-for-byte parity with Node.js:
//!   - `JSON.stringify(canonical(JSON.parse(line)))` (`Project-Sophos/admin/event-chain.mjs`)
//!   - `JSON.stringify(rest)` preserving JS `OrdinaryOwnPropertyKeys` order
//!     (`Project-Sophos/admin/tekton.mjs` `receiptHash` and `admin/mailbox.mjs` `messageHash`).

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;

const MAX_SAFE_INT: i64 = 9_007_199_254_740_991; // 2^53 - 1
const MAX_NESTING_DEPTH: usize = 512;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[derive(Clone, Debug, Eq)]
pub enum JsonString<'a> {
    /// Zero-copy slice into the input buffer (no backslash escapes).
    Borrowed(&'a str),
    /// Unescaped owned UTF-8 string (only when backslash escapes occurred).
    Owned(String),
    /// Only used when a JSON escape contains a lone UTF-16 surrogate (U+D800..U+DFFF).
    Utf16(Vec<u16>),
}

impl<'a> PartialEq for JsonString<'a> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (self.as_str(), other.as_str()) {
            (Some(a), Some(b)) => a == b,
            (None, None) => match (self, other) {
                (JsonString::Utf16(a), JsonString::Utf16(b)) => a == b,
                _ => false,
            },
            _ => false,
        }
    }
}

impl<'a> JsonString<'a> {
    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonString::Borrowed(s) => Some(s),
            JsonString::Owned(s) => Some(s.as_str()),
            JsonString::Utf16(_) => None,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        match self {
            JsonString::Borrowed(s) => s.is_empty(),
            JsonString::Owned(s) => s.is_empty(),
            JsonString::Utf16(u) => u.is_empty(),
        }
    }

    #[inline]
    fn starts_with_ascii_digit(&self) -> bool {
        match self.as_str() {
            Some(s) => s.as_bytes().first().is_some_and(u8::is_ascii_digit),
            None => false,
        }
    }

    /// Compares two strings in JavaScript UTF-16 code-unit order (`Array.prototype.sort`).
    #[inline]
    pub fn cmp_utf16(&self, other: &Self) -> Ordering {
        match (self.as_str(), other.as_str()) {
            (Some(a), Some(b)) => {
                if a.is_ascii() && b.is_ascii() {
                    a.as_bytes().cmp(b.as_bytes())
                } else {
                    a.encode_utf16().cmp(b.encode_utf16())
                }
            }
            (Some(a), None) => match other {
                JsonString::Utf16(b) => a.encode_utf16().cmp(b.iter().copied()),
                _ => unreachable!(),
            },
            (None, Some(b)) => match self {
                JsonString::Utf16(a) => a.iter().copied().cmp(b.encode_utf16()),
                _ => unreachable!(),
            },
            (None, None) => match (self, other) {
                (JsonString::Utf16(a), JsonString::Utf16(b)) => a.cmp(b),
                _ => unreachable!(),
            },
        }
    }

    /// Returns `Some(idx)` iff this string is a JavaScript array index per ECMA-262
    /// (`"0"` or `[1-9][0-9]*` representing an integer in `0..=4_294_967_294`).
    #[inline]
    pub fn js_array_index(&self) -> Option<u32> {
        let bytes = self.as_str()?.as_bytes();
        if bytes.is_empty() || bytes.len() > 10 {
            return None;
        }
        if bytes.len() == 1 {
            return if bytes[0].is_ascii_digit() {
                Some((bytes[0] - b'0') as u32)
            } else {
                None
            };
        }
        if bytes[0] == b'0' || !bytes[0].is_ascii_digit() {
            return None;
        }
        let mut val: u64 = 0;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }
            val = val * 10 + (b - b'0') as u64;
        }
        if val <= 4_294_967_294 {
            Some(val as u32)
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum JsonNumber {
    /// Exact integer within JavaScript's safe IEEE-754 integer range `[-2^53+1, 2^53-1]`.
    Int(i64),
    /// General IEEE-754 f64 number (always finite when produced by JSON parser).
    Float(f64),
}

impl JsonNumber {
    #[inline]
    pub fn is_truthy(&self) -> bool {
        match *self {
            JsonNumber::Int(n) => n != 0,
            JsonNumber::Float(f) => f != 0.0 && !f.is_nan(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue<'a> {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(JsonString<'a>),
    Array(Vec<JsonValue<'a>>),
    Object(Vec<(JsonString<'a>, JsonValue<'a>)>),
}

impl<'a> JsonValue<'a> {
    /// JavaScript truthiness (`Boolean(v)`), needed for exact parity with `event?.event_hash || event?.prev_hash`.
    #[inline]
    pub fn is_js_truthy(&self) -> bool {
        match self {
            JsonValue::Null => false,
            JsonValue::Bool(b) => *b,
            JsonValue::Number(n) => n.is_truthy(),
            JsonValue::String(s) => !s.is_empty(),
            JsonValue::Array(_) | JsonValue::Object(_) => true,
        }
    }

    #[inline]
    pub fn as_object(&self) -> Option<&[(JsonString<'a>, JsonValue<'a>)]> {
        match self {
            JsonValue::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&JsonValue<'a>> {
        let entries = self.as_object()?;
        entries
            .iter()
            .find(|(k, _)| k.as_str() == Some(key))
            .map(|(_, v)| v)
    }

    #[inline]
    pub fn get_str(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            JsonValue::String(s) => s.as_str(),
            _ => None,
        }
    }

    #[inline]
    pub fn is_string(&self) -> bool {
        matches!(self, JsonValue::String(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub offset: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON parse error at byte {}: {}", self.offset, self.message)
    }
}

impl std::error::Error for ParseError {}

/// Parses a single JSON document (matching RFC 8259 / JavaScript `JSON.parse`),
/// borrowing unescaped strings directly from `input`.
pub fn parse_json<'a>(input: &'a str) -> Result<JsonValue<'a>, ParseError> {
    let mut parser = Parser {
        input,
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("unexpected trailing characters"));
    }
    Ok(val)
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn err(&self, msg: &str) -> ParseError {
        ParseError {
            offset: self.pos,
            message: msg.to_owned(),
        }
    }

    #[inline]
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue<'a>, ParseError> {
        let b = self.peek().ok_or_else(|| self.err("unexpected end of input"))?;
        match b {
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => Ok(JsonValue::Number(self.parse_number()?)),
            _ => Err(self.err("unexpected token")),
        }
    }

    #[inline]
    fn parse_literal(&mut self, expected: &[u8], val: JsonValue<'a>) -> Result<JsonValue<'a>, ParseError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue<'a>, ParseError> {
        self.depth += 1;
        if self.depth > MAX_NESTING_DEPTH {
            return Err(self.err("maximum JSON nesting depth exceeded"));
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let v = self.parse_value()?;
            items.push(v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue<'a>, ParseError> {
        self.depth += 1;
        if self.depth > MAX_NESTING_DEPTH {
            return Err(self.err("maximum JSON nesting depth exceeded"));
        }
        self.pos += 1;
        self.skip_ws();
        let mut entries: Vec<(JsonString<'a>, JsonValue<'a>)> = Vec::with_capacity(8);
        let mut index_map: Option<HashMap<String, usize>> = None;

        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            if self.peek() != Some(b'"') {
                return Err(self.err("expected string key in object"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value()?;

            // Match V8 JSON.parse duplicate-key semantics: last value wins in first key slot.
            if let Some(ref mut map) = index_map {
                if let Some(ks) = key.as_str() {
                    if let Some(&idx) = map.get(ks) {
                        entries[idx].1 = val;
                    } else {
                        let idx = entries.len();
                        map.insert(ks.to_owned(), idx);
                        entries.push((key, val));
                    }
                } else if let Some(slot) = entries.iter_mut().find(|(k, _)| *k == key) {
                    slot.1 = val;
                } else {
                    entries.push((key, val));
                }
            } else if let Some(slot) = entries.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = val;
            } else {
                entries.push((key, val));
                if entries.len() == 32 {
                    let mut map = HashMap::with_capacity(64);
                    for (i, (k, _)) in entries.iter().enumerate() {
                        if let Some(s) = k.as_str() {
                            map.insert(s.to_owned(), i);
                        }
                    }
                    index_map = Some(map);
                }
            }

            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }

    #[inline]
    fn parse_string(&mut self) -> Result<JsonString<'a>, ParseError> {
        self.pos += 1; // skip opening '"'
        let start = self.pos;

        // Fast path: scan until '"' or '\' or invalid control byte.
        // Because `self.input` is already valid UTF-8 and '"' / '\' / < 0x20 are ASCII single bytes,
        // `&self.input[start..self.pos]` is guaranteed valid UTF-8 without re-validating!
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let slice = &self.input[start..self.pos];
                self.pos += 1;
                return Ok(JsonString::Borrowed(slice));
            }
            if b == b'\\' {
                return self.parse_string_escaped(start);
            }
            if b < 0x20 {
                return Err(self.err("unescaped control character in string"));
            }
            self.pos += 1;
        }
        Err(self.err("unterminated string"))
    }

    #[cold]
    fn parse_string_escaped(&mut self, start: usize) -> Result<JsonString<'a>, ParseError> {
        let prefix = &self.input[start..self.pos];
        let mut out_utf8 = String::with_capacity(prefix.len() + 16);
        out_utf8.push_str(prefix);
        let mut out_utf16: Option<Vec<u16>> = None;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(match out_utf16 {
                    Some(u) => JsonString::Utf16(u),
                    None => JsonString::Owned(out_utf8),
                });
            }
            if b < 0x20 {
                return Err(self.err("unescaped control character in string"));
            }
            if b != b'\\' {
                let chunk_start = self.pos;
                self.pos += 1;
                while self.pos < self.bytes.len() {
                    let c = self.bytes[self.pos];
                    if c == b'"' || c == b'\\' || c < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let s = &self.input[chunk_start..self.pos];
                if let Some(ref mut u) = out_utf16 {
                    u.extend(s.encode_utf16());
                } else {
                    out_utf8.push_str(s);
                }
                continue;
            }

            self.pos += 1;
            let esc = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
            self.pos += 1;
            let decoded_char = match esc {
                b'"' => Some('"'),
                b'\\' => Some('\\'),
                b'/' => Some('/'),
                b'b' => Some('\x08'),
                b'f' => Some('\x0c'),
                b'n' => Some('\n'),
                b'r' => Some('\r'),
                b't' => Some('\t'),
                b'u' => {
                    let u1 = self.parse_hex4()?;
                    if (0xD800..=0xDBFF).contains(&u1) {
                        if self.bytes[self.pos..].starts_with(b"\\u") {
                            let saved = self.pos;
                            self.pos += 2;
                            let u2 = self.parse_hex4()?;
                            if (0xDC00..=0xDFFF).contains(&u2) {
                                let cp = 0x10000
                                    + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                                let ch = char::from_u32(cp).expect("valid surrogate pair");
                                push_char(&mut out_utf8, &mut out_utf16, ch);
                                continue;
                            } else {
                                self.pos = saved;
                                push_lone_utf16(&mut out_utf8, &mut out_utf16, u1);
                                continue;
                            }
                        } else {
                            push_lone_utf16(&mut out_utf8, &mut out_utf16, u1);
                            continue;
                        }
                    } else if (0xDC00..=0xDFFF).contains(&u1) {
                        push_lone_utf16(&mut out_utf8, &mut out_utf16, u1);
                        continue;
                    } else {
                        Some(char::from_u32(u1 as u32).expect("non-surrogate BMP char"))
                    }
                }
                _ => return Err(self.err("invalid escape character")),
            };
            if let Some(ch) = decoded_char {
                push_char(&mut out_utf8, &mut out_utf16, ch);
            }
        }
        Err(self.err("unterminated string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, ParseError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("incomplete \\u escape"));
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            self.pos += 1;
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(self.err("invalid hex digit in \\u escape")),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonNumber, ParseError> {
        let start = self.pos;
        let neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };

        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zero in JSON number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid JSON number")),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit after decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit in exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let token = &self.input[start..self.pos];

        if !is_float && !(neg && token == "-0") {
            if let Ok(n) = token.parse::<i64>() {
                if (-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&n) {
                    return Ok(JsonNumber::Int(n));
                }
            }
        }

        let f = token.parse::<f64>().map_err(|_| self.err("failed to parse float"))?;
        if f == 0.0 {
            return Ok(JsonNumber::Int(0));
        }
        Ok(JsonNumber::Float(f))
    }
}

#[inline]
fn push_char(out_utf8: &mut String, out_utf16: &mut Option<Vec<u16>>, ch: char) {
    if let Some(u) = out_utf16 {
        let mut buf = [0u16; 2];
        u.extend_from_slice(ch.encode_utf16(&mut buf));
    } else {
        out_utf8.push(ch);
    }
}

fn push_lone_utf16(out_utf8: &mut String, out_utf16: &mut Option<Vec<u16>>, unit: u16) {
    let vec = out_utf16.get_or_insert_with(|| {
        let v: Vec<u16> = out_utf8.encode_utf16().collect();
        out_utf8.clear();
        v
    });
    vec.push(unit);
}

/// Serializes `value` as canonical key-sorted JSON (byte-for-byte identical to
/// `JSON.stringify(canonical(value))` in `event-chain.mjs`).
pub fn to_canonical_json(value: &JsonValue<'_>) -> String {
    let mut out = Vec::with_capacity(256);
    write_canonical_json(value, &mut out);
    String::from_utf8(out).expect("JSON serializer emits valid UTF-8")
}

/// Serializes `value` as canonical key-sorted JSON into `out`, skipping top-level keys in `exclude_top`.
pub fn write_canonical_json_without(value: &JsonValue<'_>, exclude_top: &[&str], out: &mut Vec<u8>) {
    match value {
        JsonValue::Object(entries) if !exclude_top.is_empty() => {
            write_object_ref(entries, true, exclude_top, out);
        }
        _ => write_canonical_json(value, out),
    }
}

/// In-place sorting canonical serializer: sorts object entries in-place with zero index-vec
/// allocations, skipping top-level keys in `exclude_top`.
pub fn write_canonical_json_in_place(
    value: &mut JsonValue<'_>,
    exclude_top: &[&str],
    out: &mut Vec<u8>,
) {
    write_value_canonical_mut(value, exclude_top, out);
}

/// Serializes `value` as canonical key-sorted JSON into `out`.
pub fn write_canonical_json(value: &JsonValue<'_>, out: &mut Vec<u8>) {
    write_value_ref(value, true, out);
}

/// Serializes `value` preserving JS `OrdinaryOwnPropertyKeys` insertion order (byte-for-byte
/// identical to `JSON.stringify(value)` in Node.js), skipping top-level keys in `exclude_top`.
pub fn write_js_json_without(value: &JsonValue<'_>, exclude_top: &[&str], out: &mut Vec<u8>) {
    match value {
        JsonValue::Object(entries) if !exclude_top.is_empty() => {
            write_object_ref(entries, false, exclude_top, out);
        }
        _ => write_value_ref(value, false, out),
    }
}

/// Serializes `value` preserving JS `OrdinaryOwnPropertyKeys` insertion order.
pub fn to_js_json(value: &JsonValue<'_>) -> String {
    let mut out = Vec::with_capacity(256);
    write_value_ref(value, false, &mut out);
    String::from_utf8(out).expect("JSON serializer emits valid UTF-8")
}

fn write_value_canonical_mut(value: &mut JsonValue<'_>, exclude: &[&str], out: &mut Vec<u8>) {
    match value {
        JsonValue::Null => out.extend_from_slice(b"null"),
        JsonValue::Bool(true) => out.extend_from_slice(b"true"),
        JsonValue::Bool(false) => out.extend_from_slice(b"false"),
        JsonValue::Number(n) => write_number(n, out),
        JsonValue::String(s) => write_json_string(s, out),
        JsonValue::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter_mut().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value_canonical_mut(item, &[], out);
            }
            out.push(b']');
        }
        JsonValue::Object(entries) => {
            entries.sort_unstable_by(|a, b| cmp_js_canonical_key(&a.0, &b.0));
            out.push(b'{');
            let mut first = true;
            for (k, v) in entries.iter_mut() {
                if !exclude.is_empty() {
                    if let Some(ks) = k.as_str() {
                        if exclude.contains(&ks) {
                            continue;
                        }
                    }
                }
                if !first {
                    out.push(b',');
                }
                first = false;
                write_json_string(k, out);
                out.push(b':');
                write_value_canonical_mut(v, &[], out);
            }
            out.push(b'}');
        }
    }
}

fn write_value_ref(value: &JsonValue<'_>, canonical: bool, out: &mut Vec<u8>) {
    match value {
        JsonValue::Null => out.extend_from_slice(b"null"),
        JsonValue::Bool(true) => out.extend_from_slice(b"true"),
        JsonValue::Bool(false) => out.extend_from_slice(b"false"),
        JsonValue::Number(n) => write_number(n, out),
        JsonValue::String(s) => write_json_string(s, out),
        JsonValue::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value_ref(item, canonical, out);
            }
            out.push(b']');
        }
        JsonValue::Object(entries) => write_object_ref(entries, canonical, &[], out),
    }
}

fn write_object_ref(
    entries: &[(JsonString<'_>, JsonValue<'_>)],
    canonical: bool,
    exclude: &[&str],
    out: &mut Vec<u8>,
) {
    out.push(b'{');
    if canonical {
        let mut indices: Vec<usize> = (0..entries.len())
            .filter(|&i| {
                exclude.is_empty()
                    || entries[i]
                        .0
                        .as_str()
                        .map(|k| !exclude.contains(&k))
                        .unwrap_or(true)
            })
            .collect();
        indices.sort_unstable_by(|&a, &b| cmp_js_canonical_key(&entries[a].0, &entries[b].0));
        for (pos, idx) in indices.into_iter().enumerate() {
            if pos > 0 {
                out.push(b',');
            }
            let (ref k, ref v) = entries[idx];
            write_json_string(k, out);
            out.push(b':');
            write_value_ref(v, true, out);
        }
    } else {
        let has_array_idx = entries
            .iter()
            .any(|(k, _)| k.starts_with_ascii_digit() && k.js_array_index().is_some());
        if !has_array_idx {
            let mut first = true;
            for (k, v) in entries {
                if !exclude.is_empty() {
                    if let Some(ks) = k.as_str() {
                        if exclude.contains(&ks) {
                            continue;
                        }
                    }
                }
                if !first {
                    out.push(b',');
                }
                first = false;
                write_json_string(k, out);
                out.push(b':');
                write_value_ref(v, false, out);
            }
        } else {
            let mut arr_keys: Vec<(u32, usize)> = Vec::new();
            let mut other_keys: Vec<usize> = Vec::new();
            for (i, (k, _)) in entries.iter().enumerate() {
                if !exclude.is_empty() {
                    if let Some(ks) = k.as_str() {
                        if exclude.contains(&ks) {
                            continue;
                        }
                    }
                }
                if let Some(idx) = k.js_array_index() {
                    arr_keys.push((idx, i));
                } else {
                    other_keys.push(i);
                }
            }
            arr_keys.sort_unstable_by_key(|&(idx, _)| idx);
            let mut first = true;
            for (_, i) in arr_keys {
                if !first {
                    out.push(b',');
                }
                first = false;
                write_json_string(&entries[i].0, out);
                out.push(b':');
                write_value_ref(&entries[i].1, false, out);
            }
            for i in other_keys {
                if !first {
                    out.push(b',');
                }
                first = false;
                write_json_string(&entries[i].0, out);
                out.push(b':');
                write_value_ref(&entries[i].1, false, out);
            }
        }
    }
    out.push(b'}');
}

/// Ordering produced by `Object.fromEntries(Object.keys(v).sort().map(...))` in V8:
/// array-index keys first in ascending numeric order, then all other keys in UTF-16 order.
#[inline]
fn cmp_js_canonical_key(a: &JsonString<'_>, b: &JsonString<'_>) -> Ordering {
    let ad = a.starts_with_ascii_digit();
    let bd = b.starts_with_ascii_digit();
    if !ad && !bd {
        return a.cmp_utf16(b);
    }
    match (a.js_array_index(), b.js_array_index()) {
        (Some(ia), Some(ib)) => ia.cmp(&ib),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.cmp_utf16(b),
    }
}

#[inline]
fn write_number(n: &JsonNumber, out: &mut Vec<u8>) {
    match *n {
        JsonNumber::Int(i) => write_i64(i, out),
        JsonNumber::Float(f) => write_js_f64(f, out),
    }
}

#[inline]
fn write_i64(n: i64, out: &mut Vec<u8>) {
    if n == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 24];
    let mut idx = buf.len();
    let neg = n < 0;
    let mut u = if neg {
        n.wrapping_neg() as u64
    } else {
        n as u64
    };
    while u > 0 {
        idx -= 1;
        buf[idx] = b'0' + (u % 10) as u8;
        u /= 10;
    }
    if neg {
        idx -= 1;
        buf[idx] = b'-';
    }
    out.extend_from_slice(&buf[idx..]);
}

/// Formats `f64` per ECMA-262 6.1.6.1.20 `Number::toString(10)` (and `null` for non-finite,
/// matching `JSON.stringify`).
pub fn write_js_f64(x: f64, out: &mut Vec<u8>) {
    if !x.is_finite() {
        out.extend_from_slice(b"null");
        return;
    }
    if x == 0.0 {
        out.push(b'0');
        return;
    }
    if x < 0.0 {
        out.push(b'-');
    }
    let abs = x.abs();

    if abs.fract() == 0.0 && abs <= MAX_SAFE_INT as f64 {
        write_i64(abs as i64, out);
        return;
    }

    let sci = format!("{abs:e}");
    let (mantissa, exp_str) = sci.split_once('e').expect("scientific format contains 'e'");
    let exp: i32 = exp_str.parse().expect("valid exponent");

    let mut digits = [0u8; 32];
    let mut k = 0usize;
    for b in mantissa.bytes() {
        if b != b'.' {
            digits[k] = b;
            k += 1;
        }
    }
    let n = exp + 1;

    if (k as i32) <= n && n <= 21 {
        out.extend_from_slice(&digits[..k]);
        for _ in 0..(n - k as i32) {
            out.push(b'0');
        }
    } else if 0 < n && n <= 21 {
        let nu = n as usize;
        out.extend_from_slice(&digits[..nu]);
        out.push(b'.');
        out.extend_from_slice(&digits[nu..k]);
    } else if -6 < n && n <= 0 {
        out.extend_from_slice(b"0.");
        for _ in 0..(-n) {
            out.push(b'0');
        }
        out.extend_from_slice(&digits[..k]);
    } else if k == 1 {
        out.push(digits[0]);
        out.push(b'e');
        if exp >= 0 {
            out.push(b'+');
            write_i64(exp as i64, out);
        } else {
            out.push(b'-');
            write_i64((-exp) as i64, out);
        }
    } else {
        out.push(digits[0]);
        out.push(b'.');
        out.extend_from_slice(&digits[1..k]);
        out.push(b'e');
        if exp >= 0 {
            out.push(b'+');
            write_i64(exp as i64, out);
        } else {
            out.push(b'-');
            write_i64((-exp) as i64, out);
        }
    }
}

#[inline]
pub fn write_json_str_escaped(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut chunk_start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b >= 0x20 && b != b'"' && b != b'\\' {
            continue;
        }
        if chunk_start < i {
            out.extend_from_slice(&bytes[chunk_start..i]);
        }
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            c => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX_LOWER[(c >> 4) as usize]);
                out.push(HEX_LOWER[(c & 0x0f) as usize]);
            }
        }
        chunk_start = i + 1;
    }
    if chunk_start < bytes.len() {
        out.extend_from_slice(&bytes[chunk_start..]);
    }
    out.push(b'"');
}

#[inline]
fn write_json_string(s: &JsonString<'_>, out: &mut Vec<u8>) {
    match s {
        // Fast path: a Borrowed string came straight from JSON input with NO backslash escapes
        // and NO raw control chars, so it can be emitted verbatim between quotes!
        JsonString::Borrowed(text) => {
            out.push(b'"');
            out.extend_from_slice(text.as_bytes());
            out.push(b'"');
        }
        JsonString::Owned(text) => write_json_str_escaped(text, out),
        JsonString::Utf16(units) => write_json_utf16(units, out),
    }
}

#[cold]
fn write_json_utf16(units: &[u16], out: &mut Vec<u8>) {
    out.push(b'"');
    let mut i = 0;
    while i < units.len() {
        let u = units[i];
        if (0xD800..=0xDBFF).contains(&u)
            && i + 1 < units.len()
            && (0xDC00..=0xDFFF).contains(&units[i + 1])
        {
            let cp = 0x10000 + (((u as u32 - 0xD800) << 10) | (units[i + 1] as u32 - 0xDC00));
            let ch = char::from_u32(cp).expect("valid surrogate pair");
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            i += 2;
            continue;
        }
        if (0xD800..=0xDFFF).contains(&u) {
            out.extend_from_slice(b"\\u");
            out.push(HEX_LOWER[((u >> 12) & 0xf) as usize]);
            out.push(HEX_LOWER[((u >> 8) & 0xf) as usize]);
            out.push(HEX_LOWER[((u >> 4) & 0xf) as usize]);
            out.push(HEX_LOWER[(u & 0xf) as usize]);
            i += 1;
            continue;
        }
        let ch = char::from_u32(u as u32).expect("BMP scalar");
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.extend_from_slice(b"\\u00");
                out.push(HEX_LOWER[(b >> 4) as usize]);
                out.push(HEX_LOWER[(b & 0x0f) as usize]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
        i += 1;
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sorts_recursively_and_follows_js_array_index_order() {
        let v = parse_json(r#"{"z":1,"10":"ten","2":"two","a":{"d":true,"c":[3,{"b":1,"a":2}]}}"#)
            .unwrap();
        assert_eq!(
            to_canonical_json(&v),
            r#"{"2":"two","10":"ten","a":{"c":[3,{"a":2,"b":1}],"d":true},"z":1}"#
        );
    }

    #[test]
    fn number_formatting_matches_ecmascript() {
        let cases = [
            ("-0", "0"),
            ("-0.0", "0"),
            ("1.0", "1"),
            ("1e5", "100000"),
            ("1e20", "100000000000000000000"),
            ("1e21", "1e+21"),
            ("1.23e21", "1.23e+21"),
            ("1e-6", "0.000001"),
            ("1e-7", "1e-7"),
            ("1.23e-7", "1.23e-7"),
            ("0.1", "0.1"),
            ("-123.456", "-123.456"),
        ];
        for (input, expected) in cases {
            let v = parse_json(input).unwrap();
            assert_eq!(to_canonical_json(&v), expected, "input={input}");
        }
    }

    #[test]
    fn strings_escapes_surrogates_and_lone_surrogates() {
        let v = parse_json(r#"{"a":"line1\n\t\"\\\u0000\u001f","emoji":"\uD83D\uDE00","lone":"\uD800"}"#)
            .unwrap();
        assert_eq!(
            to_canonical_json(&v),
            "{\"a\":\"line1\\n\\t\\\"\\\\\\u0000\\u001f\",\"emoji\":\"\u{1F600}\",\"lone\":\"\\ud800\"}"
        );
    }

    #[test]
    fn rejects_invalid_json() {
        for bad in [
            "",
            "<<<<<<< HEAD",
            "{a:1}",
            "[1,]",
            "01",
            "\"raw\nnewline\"",
            "{\"a\":1} trailing",
        ] {
            assert!(parse_json(bad).is_err(), "should reject: {bad:?}");
        }
    }

    #[test]
    fn raw_order_preserves_insertion_order_and_duplicate_last_wins() {
        let v = parse_json(r#"{"b":1,"a":2,"b":3}"#).unwrap();
        assert_eq!(to_js_json(&v), r#"{"b":3,"a":2}"#);
    }
}
