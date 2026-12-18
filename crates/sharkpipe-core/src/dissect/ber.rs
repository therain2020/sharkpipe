//! Generic ASN.1 BER/DER decoder (M12b).
//!
//! Zero-dependency TLV parser supporting:
//! - class (Universal / Application / ContextSpecific / Private) and constructed bit
//! - single-byte tags and multi-byte "high tag number" form (base-128)
//! - definite short/long-form lengths and BER indefinite length (`0x80 ... 0x00 0x00`)
//! - decode helpers for BOOLEAN, INTEGER, ENUMERATED, OCTET STRING, NULL and
//!   OBJECT IDENTIFIER (to dotted string), plus constructed-children iteration.
//!
//! All parsing is bounds-checked: malformed or truncated input yields `None`
//! (never panics).

/// ASN.1 tag class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Universal,
    Application,
    ContextSpecific,
    Private,
}

impl Class {
    pub fn from_bits(b: u8) -> Class {
        match b >> 6 {
            0 => Class::Universal,
            1 => Class::Application,
            2 => Class::ContextSpecific,
            _ => Class::Private,
        }
    }
}

// Universal tag numbers used by the helpers below.
pub const TAG_BOOLEAN: u32 = 1;
pub const TAG_INTEGER: u32 = 2;
pub const TAG_BIT_STRING: u32 = 3;
pub const TAG_OCTET_STRING: u32 = 4;
pub const TAG_NULL: u32 = 5;
pub const TAG_OBJECT_IDENTIFIER: u32 = 6;
pub const TAG_ENUMERATED: u32 = 10;
pub const TAG_SEQUENCE: u32 = 16;
pub const TAG_SET: u32 = 17;

/// Decoded ASN.1 tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    pub class: Class,
    pub constructed: bool,
    pub number: u32,
}

impl Tag {
    pub fn is_universal(&self, number: u32) -> bool {
        self.class == Class::Universal && self.number == number
    }

    pub fn is_context(&self, number: u32) -> bool {
        self.class == Class::ContextSpecific && self.number == number
    }
}

/// A parsed TLV element borrowing from the input buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: Tag,
    /// Content octets. For indefinite-length TLVs this excludes the EOC `00 00`.
    pub value: &'a [u8],
    /// The complete encoding (identifier + length + value [+ EOC]).
    pub raw: &'a [u8],
    /// Number of bytes consumed in the input buffer (`== raw.len()`).
    pub encoded_len: usize,
    /// True when the length was encoded in the indefinite form.
    pub indefinite: bool,
}

impl<'a> Tlv<'a> {
    /// True for a universal TLV with the given tag number.
    pub fn is_universal(&self, number: u32) -> bool {
        self.tag.is_universal(number)
    }

    /// True for a context-specific TLV `[number]`.
    pub fn is_context(&self, number: u32) -> bool {
        self.tag.is_context(number)
    }

    pub fn is_constructed(&self) -> bool {
        self.tag.constructed
    }

    /// Parse the immediate children of a constructed TLV. Returns an empty
    /// vector for primitives or on malformed content (stops at the first error).
    pub fn children(&self) -> Vec<Tlv<'a>> {
        let mut out = Vec::new();
        let mut rest = self.value;
        while !rest.is_empty() {
            match parse_tlv(rest) {
                Some(t) if t.encoded_len > 0 => {
                    let n = t.encoded_len;
                    out.push(t);
                    rest = &rest[n..];
                }
                _ => break,
            }
        }
        out
    }

    pub fn as_integer(&self) -> Option<i64> {
        decode_integer(self)
    }

    pub fn as_unsigned(&self) -> Option<u64> {
        decode_unsigned(self)
    }

    pub fn as_bool(&self) -> Option<bool> {
        decode_boolean(self)
    }

    pub fn as_octet_string(&self) -> Option<Vec<u8>> {
        decode_octet_string(self)
    }

    pub fn as_oid(&self) -> Option<String> {
        decode_oid(self)
    }

    pub fn is_null(&self) -> bool {
        decode_null(self).is_some()
    }
}

/// Parse one TLV from the start of `buf`. Returns `None` if the identifier,
/// length or content is malformed or truncated.
pub fn parse_tlv(buf: &[u8]) -> Option<Tlv<'_>> {
    let first = *buf.first()?;
    // 0x00 is the reserved EOC identifier; reject it as a standalone TLV.
    if first == 0x00 {
        return None;
    }
    let class = Class::from_bits(first);
    let constructed = (first & 0x20) != 0;
    let mut pos = 1usize;

    let number: u32 = if first & 0x1f == 0x1f {
        // High-tag-number form: base-128, MSB=continuation.
        let mut n: u32 = 0;
        let mut count = 0u32;
        loop {
            let b = *buf.get(pos)?;
            pos += 1;
            count += 1;
            if count > 5 {
                return None;
            }
            n = n.checked_mul(128)?.checked_add((b & 0x7f) as u32)?;
            if b & 0x80 == 0 {
                break;
            }
        }
        n
    } else {
        (first & 0x1f) as u32
    };
    let tag = Tag {
        class,
        constructed,
        number,
    };

    let len_byte = *buf.get(pos)?;
    pos += 1;

    if len_byte == 0x80 {
        // Indefinite length: only valid for constructed types (BER).
        if !constructed {
            return None;
        }
        let val_start = pos;
        let mut scan = pos;
        loop {
            let rest = buf.get(scan..)?;
            if rest.len() < 2 {
                return None;
            }
            if rest[0] == 0x00 && rest[1] == 0x00 {
                break;
            }
            let child = parse_tlv(rest)?;
            if child.encoded_len == 0 {
                return None;
            }
            scan = scan.checked_add(child.encoded_len)?;
        }
        let total = scan.checked_add(2)?;
        return Some(Tlv {
            tag,
            value: &buf[val_start..scan],
            raw: &buf[..total],
            encoded_len: total,
            indefinite: true,
        });
    }

    let len: usize = if len_byte & 0x80 == 0 {
        len_byte as usize
    } else {
        // Long-form definite length: `len_byte & 0x7f` length octets follow.
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 8 {
            return None;
        }
        let mut l: usize = 0;
        for i in 0..n {
            let b = *buf.get(pos.checked_add(i)?)?;
            l = l.checked_mul(256)?.checked_add(b as usize)?;
        }
        pos = pos.checked_add(n)?;
        l
    };

    let end = pos.checked_add(len)?;
    let value = buf.get(pos..end)?;
    Some(Tlv {
        tag,
        value,
        raw: &buf[..end],
        encoded_len: end,
        indefinite: false,
    })
}

/// Parse consecutive TLVs from `buf`, stopping at the first error. EOC `00 00`
/// terminates iteration.
pub fn parse_all(buf: &[u8]) -> Vec<Tlv<'_>> {
    let mut out = Vec::new();
    let mut rest = buf;
    while !rest.is_empty() {
        if rest.len() >= 2 && rest[0] == 0x00 && rest[1] == 0x00 {
            break;
        }
        match parse_tlv(rest) {
            Some(t) if t.encoded_len > 0 => {
                let n = t.encoded_len;
                out.push(t);
                rest = &rest[n..];
            }
            _ => break,
        }
    }
    out
}

/// Decode a two's-complement big-endian signed integer from content octets.
pub fn decode_signed_bytes(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() {
        return None;
    }
    // Strip redundant leading sign-extension bytes.
    let mut s = bytes;
    while s.len() > 1 {
        let redundant_positive = s[0] == 0x00 && (s[1] & 0x80) == 0;
        let redundant_negative = s[0] == 0xff && (s[1] & 0x80) != 0;
        if redundant_positive || redundant_negative {
            s = &s[1..];
        } else {
            break;
        }
    }
    if s.len() > 8 {
        return None;
    }
    let mut v: i64 = if s[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in s {
        v = (v << 8) | (b as i64);
    }
    Some(v)
}

/// Decode an unsigned big-endian integer from content octets (rejects negatives).
pub fn decode_unsigned_bytes(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] & 0x80 != 0 {
        return None;
    }
    let mut s = bytes;
    while s.len() > 1 && s[0] == 0x00 {
        s = &s[1..];
    }
    if s.len() > 8 {
        return None;
    }
    let mut v: u64 = 0;
    for &b in s {
        v = (v << 8) | (b as u64);
    }
    Some(v)
}

/// Decode a universal INTEGER (tag 2).
pub fn decode_integer(tlv: &Tlv<'_>) -> Option<i64> {
    if !tlv.is_universal(TAG_INTEGER) {
        return None;
    }
    decode_signed_bytes(tlv.value)
}

/// Decode a universal ENUMERATED (tag 10). Numerically identical to INTEGER.
pub fn decode_enumerated(tlv: &Tlv<'_>) -> Option<i64> {
    if !tlv.is_universal(TAG_ENUMERATED) {
        return None;
    }
    decode_signed_bytes(tlv.value)
}

/// Decode a universal INTEGER as an unsigned value (rejects negatives).
pub fn decode_unsigned(tlv: &Tlv<'_>) -> Option<u64> {
    if !tlv.is_universal(TAG_INTEGER) {
        return None;
    }
    decode_unsigned_bytes(tlv.value)
}

/// Decode a universal BOOLEAN (tag 1, single content octet; 0 = false, else true).
pub fn decode_boolean(tlv: &Tlv<'_>) -> Option<bool> {
    if !tlv.is_universal(TAG_BOOLEAN) || tlv.value.len() != 1 {
        return None;
    }
    Some(tlv.value[0] != 0)
}

/// Decode a universal NULL (tag 5, zero-length content).
pub fn decode_null(tlv: &Tlv<'_>) -> Option<()> {
    if !tlv.is_universal(TAG_NULL) || !tlv.value.is_empty() {
        return None;
    }
    Some(())
}

/// Decode a universal OCTET STRING (tag 4). Constructed encodings are
/// concatenated recursively.
pub fn decode_octet_string(tlv: &Tlv<'_>) -> Option<Vec<u8>> {
    if !tlv.is_universal(TAG_OCTET_STRING) {
        return None;
    }
    if !tlv.tag.constructed {
        return Some(tlv.value.to_vec());
    }
    let mut out = Vec::new();
    let mut rest = tlv.value;
    while !rest.is_empty() {
        let child = parse_tlv(rest)?;
        if !child.is_universal(TAG_OCTET_STRING) {
            return None;
        }
        out.extend_from_slice(&decode_octet_string(&child)?);
        if child.encoded_len == 0 {
            return None;
        }
        rest = &rest[child.encoded_len..];
    }
    Some(out)
}

/// Decode a universal OBJECT IDENTIFIER (tag 6) into dotted-decimal form.
pub fn decode_oid(tlv: &Tlv<'_>) -> Option<String> {
    if !tlv.is_universal(TAG_OBJECT_IDENTIFIER) || tlv.tag.constructed {
        return None;
    }
    if tlv.value.is_empty() {
        return None;
    }
    let mut subids: Vec<u64> = Vec::new();
    let mut cur: u64 = 0;
    let mut pending = false;
    for &b in tlv.value {
        cur = cur.checked_mul(128)?.checked_add((b & 0x7f) as u64)?;
        pending = true;
        if b & 0x80 == 0 {
            subids.push(cur);
            cur = 0;
            pending = false;
        }
    }
    if pending || subids.is_empty() {
        return None;
    }
    let first = subids[0];
    let (a, b) = if first < 40 {
        (0u64, first)
    } else if first < 80 {
        (1u64, first - 40)
    } else {
        (2u64, first - 80)
    };
    let mut parts: Vec<String> = Vec::with_capacity(subids.len() + 1);
    parts.push(a.to_string());
    parts.push(b.to_string());
    for &s in &subids[1..] {
        parts.push(s.to_string());
    }
    Some(parts.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitive_integer_positive_negative() {
        let t = parse_tlv(&[0x02, 0x01, 0x2a]).unwrap();
        assert_eq!(t.tag.class, Class::Universal);
        assert!(!t.tag.constructed);
        assert_eq!(t.tag.number, TAG_INTEGER);
        assert_eq!(t.value, &[0x2a]);
        assert_eq!(t.encoded_len, 3);
        assert_eq!(t.as_integer(), Some(42));

        // -1 = 0xff
        let t = parse_tlv(&[0x02, 0x01, 0xff]).unwrap();
        assert_eq!(t.as_integer(), Some(-1));

        // -128 = 0x80
        let t = parse_tlv(&[0x02, 0x01, 0x80]).unwrap();
        assert_eq!(t.as_integer(), Some(-128));

        // 0x00 0x80 = 128 (needs leading zero for positive)
        let t = parse_tlv(&[0x02, 0x02, 0x00, 0x80]).unwrap();
        assert_eq!(t.as_integer(), Some(128));
        assert_eq!(t.as_unsigned(), Some(128));

        // Negative is rejected as unsigned.
        let t = parse_tlv(&[0x02, 0x01, 0xff]).unwrap();
        assert_eq!(t.as_unsigned(), None);

        // Non-minimal padding accepted.
        let t = parse_tlv(&[0x02, 0x03, 0x00, 0x00, 0x05]).unwrap();
        assert_eq!(t.as_integer(), Some(5));

        // 4-byte request id.
        let t = parse_tlv(&[0x02, 0x04, 0x12, 0x34, 0x56, 0x78]).unwrap();
        assert_eq!(t.as_integer(), Some(0x12345678));
    }

    #[test]
    fn enumerated_boolean_null() {
        let t = parse_tlv(&[0x0a, 0x01, 0x03]).unwrap();
        assert_eq!(decode_enumerated(&t), Some(3));
        assert_eq!(t.as_integer(), None); // wrong tag for INTEGER helper

        let t = parse_tlv(&[0x01, 0x01, 0x00]).unwrap();
        assert_eq!(t.as_bool(), Some(false));
        let t = parse_tlv(&[0x01, 0x01, 0xff]).unwrap();
        assert_eq!(t.as_bool(), Some(true));
        // BOOLEAN must be exactly one content octet.
        assert_eq!(parse_tlv(&[0x01, 0x02, 0x00, 0x01]).unwrap().as_bool(), None);

        let t = parse_tlv(&[0x05, 0x00]).unwrap();
        assert!(t.is_null());
        assert_eq!(t.value.len(), 0);
        assert_eq!(t.encoded_len, 2);
        assert!(!parse_tlv(&[0x05, 0x01, 0x00]).unwrap().is_null());
    }

    #[test]
    fn octet_string_primitive_and_long_form_length() {
        let t = parse_tlv(&[0x04, 0x03, b'a', b'b', b'c']).unwrap();
        assert_eq!(t.as_octet_string(), Some(b"abc".to_vec()));

        // Long form: 0x81 <len> for lengths 128..255.
        let mut v = vec![0x04, 0x81, 200];
        v.extend_from_slice(&[0x41u8; 200]);
        let t = parse_tlv(&v).unwrap();
        assert_eq!(t.value.len(), 200);
        assert_eq!(t.encoded_len, 203);
        assert_eq!(t.as_octet_string().unwrap().len(), 200);

        // Long form: 0x82 hi lo for lengths >= 256.
        let mut v = vec![0x04, 0x82, 0x01, 0x2c];
        v.extend_from_slice(&[0x42u8; 300]);
        let t = parse_tlv(&v).unwrap();
        assert_eq!(t.value.len(), 300);
        assert_eq!(t.encoded_len, 304);
    }

    #[test]
    fn constructed_octet_string_concatenates() {
        // 0x24 (constructed OCTET STRING) { "ab", "cd" }
        let buf = [0x24, 0x08, 0x04, 0x02, b'a', b'b', 0x04, 0x02, b'c', b'd'];
        let t = parse_tlv(&buf).unwrap();
        assert!(t.tag.constructed);
        assert_eq!(t.as_octet_string(), Some(b"abcd".to_vec()));
    }

    #[test]
    fn high_tag_number_form() {
        // Application class, constructed, tag 31 -> 0x7F 0x1F
        let buf = [0x7f, 0x1f, 0x01, 0x55];
        let t = parse_tlv(&buf).unwrap();
        assert_eq!(t.tag.class, Class::Application);
        assert!(t.tag.constructed);
        assert_eq!(t.tag.number, 31);
        assert_eq!(t.value, &[0x55]);

        // Tag 201: 201 = 1*128 + 73 -> 0x81, 0x49
        let buf = [0x3f, 0x81, 0x49, 0x00];
        let t = parse_tlv(&buf).unwrap();
        assert_eq!(t.tag.class, Class::Universal);
        assert_eq!(t.tag.number, 201);
        assert_eq!(t.value.len(), 0);

        // Truncated high tag -> None.
        assert!(parse_tlv(&[0x1f, 0x81]).is_none());
    }

    #[test]
    fn context_tags_constructed_and_primitive() {
        // [0] constructed, empty content -> SNMP GetRequest PDU header w/ length 0
        let t = parse_tlv(&[0xa0, 0x00]).unwrap();
        assert_eq!(t.tag.class, Class::ContextSpecific);
        assert!(t.tag.constructed);
        assert_eq!(t.tag.number, 0);
        assert!(t.is_context(0));

        // [2] primitve, 1 byte content (SNMP noSuchObject)
        let t = parse_tlv(&[0x82, 0x00]).unwrap();
        assert_eq!(t.tag.class, Class::ContextSpecific);
        assert!(!t.tag.constructed);
        assert_eq!(t.tag.number, 2);
    }

    #[test]
    fn indefinite_length_sequence_and_nested() {
        // SEQUENCE (indefinite) { INTEGER 1, OCTET STRING "hi" } EOC
        let buf = [
            0x30, 0x80, 0x02, 0x01, 0x01, 0x04, 0x02, b'h', b'i', 0x00, 0x00,
        ];
        let t = parse_tlv(&buf).unwrap();
        assert!(t.indefinite);
        assert_eq!(t.encoded_len, buf.len());
        assert_eq!(t.raw.len(), buf.len());
        let kids = t.children();
        assert_eq!(kids.len(), 2);
        assert_eq!(kids[0].as_integer(), Some(1));
        assert_eq!(kids[1].as_octet_string(), Some(b"hi".to_vec()));

        // Nested indefinite: outer { inner { int 7 } } EOC EOC
        let buf = [
            0x30, 0x80, 0x30, 0x80, 0x02, 0x01, 0x07, 0x00, 0x00, 0x00, 0x00,
        ];
        let t = parse_tlv(&buf).unwrap();
        assert_eq!(t.encoded_len, buf.len());
        let kids = t.children();
        assert_eq!(kids.len(), 1);
        let inner = kids[0].children();
        assert_eq!(inner.len(), 1);
        assert_eq!(inner[0].as_integer(), Some(7));

        // Unterminated indefinite -> None.
        let buf = [0x30, 0x80, 0x02, 0x01, 0x01];
        assert!(parse_tlv(&buf).is_none());

        // Indefinite length on a primitive is invalid.
        assert!(parse_tlv(&[0x02, 0x80, 0x00, 0x00]).is_none());
    }

    #[test]
    fn oid_decoding() {
        // 1.3.6.1.2.1.1.1.0
        let buf = [
            0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00,
        ];
        let t = parse_tlv(&buf).unwrap();
        assert_eq!(t.as_oid(), Some("1.3.6.1.2.1.1.1.0".to_string()));

        // 0.0 -> 0x00
        let t = parse_tlv(&[0x06, 0x01, 0x00]).unwrap();
        assert_eq!(t.as_oid(), Some("0.0".to_string()));

        // 2.999 -> 2*40+999 = 1079 = 0x88 0x37
        let t = parse_tlv(&[0x06, 0x02, 0x88, 0x37]).unwrap();
        assert_eq!(t.as_oid(), Some("2.999".to_string()));

        // 1.2.840.113549 (rsaEncryption-like)
        let buf = [0x06, 0x06, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d];
        let t = parse_tlv(&buf).unwrap();
        assert_eq!(t.as_oid(), Some("1.2.840.113549".to_string()));

        // Truncated subidentifier (continuation bit set at end) -> None.
        let t = parse_tlv(&[0x06, 0x02, 0x2b, 0x86]).unwrap();
        assert_eq!(t.as_oid(), None);

        // Empty content -> None.
        let t = parse_tlv(&[0x06, 0x00]).unwrap();
        assert_eq!(t.as_oid(), None);
    }

    #[test]
    fn sequence_children_and_parse_all() {
        // SEQUENCE { INTEGER 1, BOOLEAN true }
        let buf = [0x30, 0x06, 0x02, 0x01, 0x01, 0x01, 0x01, 0xff];
        let t = parse_tlv(&buf).unwrap();
        assert!(t.is_universal(TAG_SEQUENCE));
        let kids = t.children();
        assert_eq!(kids.len(), 2);
        assert_eq!(kids[0].as_integer(), Some(1));
        assert_eq!(kids[1].as_bool(), Some(true));

        // parse_all over concatenated TLVs.
        let all = parse_all(&buf);
        assert_eq!(all.len(), 1);
        let all = parse_all(&[0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].as_integer(), Some(2));

        // SET iteration.
        let set = [0x31, 0x03, 0x02, 0x01, 0x09];
        let t = parse_tlv(&set).unwrap();
        assert!(t.is_universal(TAG_SET));
        assert_eq!(t.children()[0].as_integer(), Some(9));
    }

    #[test]
    fn truncated_and_malformed_return_none_without_panic() {
        let sample = [
            0x30u8, 0x10, 0x02, 0x04, 0x12, 0x34, 0x56, 0x78, 0x04, 0x08, b'c', b'o', b'm', b'm',
            b'u', b'n', b'i', b't', 0xa0, 0x00,
        ];
        for i in 0..sample.len() {
            // Every prefix must not panic; full TLV needs 18 bytes.
            let t = parse_tlv(&sample[..i]);
            if i < 18 {
                assert!(t.is_none(), "prefix len {} unexpectedly parsed", i);
            }
        }
        assert!(parse_tlv(&[]).is_none());
        assert!(parse_tlv(&[0x00]).is_none());
        assert!(parse_tlv(&[0x00, 0x00]).is_none());
        // Huge long-form length must fail cleanly.
        assert!(parse_tlv(&[0x04, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_none());
        // Length longer than buffer.
        assert!(parse_tlv(&[0x04, 0x10, 0x01, 0x02]).is_none());
        // 9 length octets rejected.
        assert!(parse_tlv(&[0x04, 0x89, 0, 0, 0, 0, 0, 0, 0, 0, 1]).is_none());
    }
}
