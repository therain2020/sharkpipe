//! Schema-less protobuf wire-format decoder (zero-dependency).
//!
//! Supports wire types 0 (varint), 1 (64-bit), 2 (length-delimited) and 5
//! (32-bit). Groups (3/4) and reserved wire types (6/7) are rejected
//! gracefully (parsing stops, no panic). Length-delimited fields are
//! heuristically interpreted as nested messages when their payload parses
//! cleanly as protobuf fields, up to [`MAX_DEPTH`] levels; beyond that they
//! fall back to string/bytes formatting.

/// Maximum number of fields decoded per message (guards against blowups).
pub const MAX_FIELDS: usize = 256;

/// Maximum nesting depth for heuristic nested-message interpretation.
pub const MAX_DEPTH: usize = 3;

/// Maximum valid protobuf field number (2^29 - 1).
const MAX_FIELD_NUMBER: u64 = (1 << 29) - 1;

#[derive(Debug, Clone, PartialEq)]
pub enum ProtoValue {
    Varint(u64),
    Fixed64(u64),
    Bytes(Vec<u8>),
    Fixed32(u32),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProtoField {
    pub number: u64,
    pub wire_type: u64,
    pub value: ProtoValue,
}

/// Decode a protobuf message. Malformed/truncated input returns the fields
/// parsed before the error (possibly empty); never panics.
pub fn decode_message(buf: &[u8]) -> Vec<ProtoField> {
    parse_fields(buf).0
}

/// Decode a protobuf message with an explicit nesting depth budget. When
/// `depth` exceeds [`MAX_DEPTH`] an empty field list is returned. Nested
/// length-delimited fields are represented as [`ProtoValue::Bytes`]; pass the
/// same `depth` to [`format_value`] / [`flatten_fields`] to render them as
/// nested messages (up to `MAX_DEPTH` levels, then string/bytes).
pub fn decode_nested(buf: &[u8], depth: usize) -> Vec<ProtoField> {
    if depth > MAX_DEPTH {
        return Vec::new();
    }
    parse_fields(buf).0
}

/// Parse fields until the buffer ends or an error occurs. Returns
/// `(fields, clean)` where `clean` is true only if the whole buffer parsed
/// without error and the field cap was not exceeded.
fn parse_fields(buf: &[u8]) -> (Vec<ProtoField>, bool) {
    let mut fields: Vec<ProtoField> = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        if fields.len() >= MAX_FIELDS {
            return (fields, false);
        }
        let Some((key, next)) = read_varint(buf, pos) else {
            return (fields, false);
        };
        pos = next;
        let number = key >> 3;
        let wire_type = key & 7;
        if number == 0 || number > MAX_FIELD_NUMBER {
            return (fields, false);
        }
        let value = match wire_type {
            0 => {
                let Some((v, next)) = read_varint(buf, pos) else {
                    return (fields, false);
                };
                pos = next;
                ProtoValue::Varint(v)
            }
            1 => {
                if pos + 8 > buf.len() {
                    return (fields, false);
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&buf[pos..pos + 8]);
                pos += 8;
                ProtoValue::Fixed64(u64::from_le_bytes(arr))
            }
            2 => {
                let Some((len, next)) = read_varint(buf, pos) else {
                    return (fields, false);
                };
                pos = next;
                let Ok(len) = usize::try_from(len) else {
                    return (fields, false);
                };
                let Some(end) = pos.checked_add(len) else {
                    return (fields, false);
                };
                if end > buf.len() {
                    return (fields, false);
                }
                let bytes = buf[pos..end].to_vec();
                pos = end;
                ProtoValue::Bytes(bytes)
            }
            5 => {
                if pos + 4 > buf.len() {
                    return (fields, false);
                }
                let mut arr = [0u8; 4];
                arr.copy_from_slice(&buf[pos..pos + 4]);
                pos += 4;
                ProtoValue::Fixed32(u32::from_le_bytes(arr))
            }
            // Wire types 3/4 (deprecated groups) and 6/7 (reserved) are
            // rejected: stop parsing rather than misreading the stream.
            _ => return (fields, false),
        };
        fields.push(ProtoField {
            number,
            wire_type,
            value,
        });
    }
    (fields, true)
}

/// Read a base-128 varint (max 10 bytes for u64). Returns `(value, next_pos)`.
fn read_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for i in 0..10 {
        let b = *buf.get(pos)?;
        pos += 1;
        if i == 9 && b > 1 {
            return None; // overflow / continuation bit on 10th byte
        }
        result |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((result, pos));
        }
        shift += 7;
    }
    None
}

/// True if `buf` is valid UTF-8 containing no control characters.
fn is_printable(buf: &[u8]) -> bool {
    match std::str::from_utf8(buf) {
        Ok(s) => s.chars().all(|c| !c.is_control()),
        Err(_) => false,
    }
}

/// Heuristic: `buf` looks like a nested protobuf message when it is non-empty,
/// not plain printable text, and parses cleanly (fully consumed) as fields.
pub fn looks_like_message(buf: &[u8]) -> bool {
    if buf.is_empty() || is_printable(buf) {
        return false;
    }
    let (fields, clean) = parse_fields(buf);
    clean && !fields.is_empty()
}

/// Human-readable name for a protobuf wire type.
pub fn wire_type_name(wire_type: u64) -> &'static str {
    match wire_type {
        0 => "varint",
        1 => "64-bit",
        2 => "length-delimited",
        5 => "32-bit",
        _ => "unknown",
    }
}

/// Format a single protobuf value. Length-delimited payloads that look like a
/// nested message (and are within `depth < MAX_DEPTH`) render as
/// `{field: value, ...}`; otherwise printable UTF-8 renders as a quoted
/// string and other bytes render as `0x...` hex.
pub fn format_value(value: &ProtoValue, depth: usize) -> String {
    match value {
        ProtoValue::Varint(v) => v.to_string(),
        ProtoValue::Fixed64(v) => v.to_string(),
        ProtoValue::Fixed32(v) => v.to_string(),
        ProtoValue::Bytes(b) => format_bytes(b, depth),
    }
}

fn format_bytes(b: &[u8], depth: usize) -> String {
    if depth < MAX_DEPTH && looks_like_message(b) {
        let (inner, clean) = parse_fields(b);
        if clean {
            return format!("{{{}}}", format_message_depth(&inner, depth + 1));
        }
    }
    if b.is_empty() {
        return "\"\"".to_string();
    }
    if is_printable(b) {
        let s = String::from_utf8_lossy(b);
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                other => out.push(other),
            }
        }
        out.push('"');
        out
    } else {
        format!("0x{}", crate::bytes::hex(b))
    }
}

/// Format all fields of a message as `number: value, ...`.
pub fn format_message(fields: &[ProtoField], depth: usize) -> String {
    format_message_depth(fields, depth)
}

fn format_message_depth(fields: &[ProtoField], depth: usize) -> String {
    let mut out = String::new();
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&format!("{}: {}", f.number, format_value(&f.value, depth)));
    }
    out
}

/// Flatten fields depth-first into `(number, wire_type, formatted value)`
/// entries for field emission, capping at `max` entries. Nested messages are
/// emitted as their summary value followed by their child fields.
pub fn flatten_fields(fields: &[ProtoField], depth: usize, max: usize) -> Vec<(u64, u64, String)> {
    let mut out = Vec::new();
    flatten_into(fields, depth, max, &mut out);
    out
}

fn flatten_into(
    fields: &[ProtoField],
    depth: usize,
    max: usize,
    out: &mut Vec<(u64, u64, String)>,
) {
    for f in fields {
        if out.len() >= max {
            return;
        }
        out.push((f.number, f.wire_type, format_value(&f.value, depth)));
        if let ProtoValue::Bytes(b) = &f.value {
            if depth < MAX_DEPTH && looks_like_message(b) {
                let (inner, clean) = parse_fields(b);
                if clean {
                    flatten_into(&inner, depth + 1, max, out);
                }
            }
        }
    }
}
