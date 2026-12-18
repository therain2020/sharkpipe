//! Kerberos (RFC 4120) dissection — UDP port 88 and TCP stream (4-byte
//! big-endian length-prefixed records).
//!
//! Uses the BER helpers to decode the top-level APPLICATION tag:
//! 10=AS-REQ, 11=AS-REP, 12=TGS-REQ, 13=TGS-REP, 30=KRB-ERROR. Best-effort
//! extraction of realm / cname / sname / error-code from the request/reply
//! body; malformed or truncated input falls back to `data` (UDP) or a Note.

use super::ber::{self, Class, Tlv};
use super::{data, Ctx, PacketBuilder};
use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};

const PROTO: &str = "kerberos";
const NAME: &str = "Kerberos";
/// Upper bound on a single TCP record payload.
const MAX_TCP_MESSAGE: usize = 4 * 1024 * 1024;
/// Recursion limit for best-effort nested extraction.
const MAX_DEPTH: usize = 8;

#[derive(Default, Debug)]
struct KerberosInfo {
    msg_type: u32,
    realm: Option<String>,
    cname: Option<String>,
    sname: Option<String>,
    error_code: Option<u64>,
}

struct KerberosField {
    name: &'static str,
    label: &'static str,
    value: FieldValue,
    display: String,
}

fn msg_type_name(t: u32) -> String {
    match t {
        10 => "AS-REQ".to_string(),
        11 => "AS-REP".to_string(),
        12 => "TGS-REQ".to_string(),
        13 => "TGS-REP".to_string(),
        30 => "KRB-ERROR".to_string(),
        other => format!("Application {}", other),
    }
}

fn child<'a, 'b>(kids: &'b [Tlv<'a>], tag: u32) -> Option<&'b Tlv<'a>> {
    kids.iter().find(|c| c.is_context(tag))
}

fn is_string_tag(t: &Tlv) -> bool {
    t.tag.class == Class::Universal
        && matches!(t.tag.number, 27 | 4 | 12 | 19 | 22)
}

/// String carried by a TLV (GeneralString / OCTET STRING / UTF8String / ...),
/// recursing into constructed wrappers.
fn extract_string(tlv: &Tlv, depth: usize) -> Option<String> {
    if depth > MAX_DEPTH {
        return None;
    }
    if is_string_tag(tlv) {
        return Some(String::from_utf8_lossy(tlv.value).into_owned());
    }
    if tlv.tag.constructed {
        for c in tlv.children() {
            if let Some(s) = extract_string(&c, depth + 1) {
                return Some(s);
            }
        }
    }
    None
}

/// First non-empty string in `tlv` (depth-limited).
fn first_general_string(tlv: &Tlv, depth: usize) -> Option<String> {
    if depth > MAX_DEPTH {
        return None;
    }
    if is_string_tag(tlv) {
        let s = String::from_utf8_lossy(tlv.value).into_owned();
        if !s.is_empty() {
            return Some(s);
        }
    }
    if tlv.tag.constructed {
        for c in tlv.children() {
            if let Some(s) = first_general_string(&c, depth + 1) {
                return Some(s);
            }
        }
    }
    None
}

/// First component of a PrincipalName: name-string [1] SEQUENCE OF GeneralString.
fn principal_first(tlv: &Tlv) -> Option<String> {
    if tlv.tag.constructed {
        for c in tlv.children() {
            if c.is_context(1) || c.is_universal(ber::TAG_SEQUENCE) {
                if let Some(s) = first_general_string(&c, 1) {
                    return Some(s);
                }
            }
        }
    }
    first_general_string(tlv, 1)
}

fn extract_int(tlv: &Tlv, depth: usize) -> Option<i64> {
    if depth > MAX_DEPTH {
        return None;
    }
    if tlv.is_universal(ber::TAG_INTEGER) {
        return tlv.as_integer();
    }
    if tlv.tag.constructed {
        for c in tlv.children() {
            if let Some(v) = extract_int(&c, depth + 1) {
                return Some(v);
            }
        }
    }
    None
}

fn parse_message(payload: &[u8]) -> Option<KerberosInfo> {
    let top = ber::parse_tlv(payload)?;
    if top.tag.class != Class::Application || !top.tag.constructed {
        return None;
    }
    let msg_type = top.tag.number;
    if !matches!(msg_type, 10 | 11 | 12 | 13 | 30) {
        return None;
    }
    let mut info = KerberosInfo {
        msg_type,
        ..Default::default()
    };
    let children = top.children();
    match msg_type {
        10 | 12 => {
            // KDC-REQ: req-body [4] { cname [1], realm [2], sname [3], ... }
            if let Some(body) = child(&children, 4) {
                let kids = body.children();
                if let Some(r) = child(&kids, 2) {
                    info.realm = extract_string(r, 0);
                }
                if let Some(c) = child(&kids, 1) {
                    info.cname = principal_first(c);
                }
                if let Some(s) = child(&kids, 3) {
                    info.sname = principal_first(s);
                }
            }
        }
        11 | 13 => {
            // KDC-REP: crealm [3], cname [4]
            if let Some(r) = child(&children, 3) {
                info.realm = extract_string(r, 0);
            }
            if let Some(c) = child(&children, 4) {
                info.cname = principal_first(c);
            }
        }
        30 => {
            // KRB-ERROR: error-code [6], crealm [7], cname [8], realm [9], sname [10]
            if let Some(e) = child(&children, 6) {
                if let Some(v) = extract_int(e, 0) {
                    if v >= 0 {
                        info.error_code = Some(v as u64);
                    }
                }
            }
            if let Some(r) = child(&children, 9).or_else(|| child(&children, 7)) {
                info.realm = extract_string(r, 0);
            }
            if let Some(c) = child(&children, 8) {
                info.cname = principal_first(c);
            }
            if let Some(s) = child(&children, 10) {
                info.sname = principal_first(s);
            }
        }
        _ => {}
    }
    Some(info)
}

fn build_fields(info: &KerberosInfo) -> Vec<KerberosField> {
    let mut fs = Vec::new();
    fs.push(KerberosField {
        name: "kerberos.msg_type",
        label: "Message Type",
        value: FieldValue::U64(info.msg_type as u64),
        display: msg_type_name(info.msg_type),
    });
    for (name, label, val) in [
        ("kerberos.realm", "Realm", &info.realm),
        ("kerberos.cname", "Client Name", &info.cname),
        ("kerberos.sname", "Server Name", &info.sname),
    ] {
        if let Some(v) = val {
            fs.push(KerberosField {
                name,
                label,
                value: FieldValue::Str(v.clone()),
                display: v.clone(),
            });
        }
    }
    if let Some(code) = info.error_code {
        fs.push(KerberosField {
            name: "kerberos.error_code",
            label: "Error Code",
            value: FieldValue::U64(code),
            display: code.to_string(),
        });
    }
    fs
}

fn info_line(info: &KerberosInfo) -> String {
    let name = msg_type_name(info.msg_type);
    match &info.realm {
        Some(r) => format!("{} ({})", name, r),
        None => name,
    }
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let p = &frame[off..end];
    let Some(info) = parse_message(p) else {
        data::dissect(ctx, frame, off, b);
        b.expert(Severity::Note, "Malformed", "Kerberos message truncated/malformed");
        return;
    };
    b.layer(PROTO, NAME, off, end);
    for f in build_fields(&info) {
        b.field(f.name, f.label, f.value, f.display);
    }
    b.set_info(info_line(&info));
}

pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_dir(c2s, out);
    dissect_dir(s2c, out);
}

fn dissect_dir(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let b = &stream.bytes;
    let mut pos = 0usize;
    while pos + 4 <= b.len() {
        let len = u32::from_be_bytes([b[pos], b[pos + 1], b[pos + 2], b[pos + 3]]) as usize;
        if len == 0 || len > MAX_TCP_MESSAGE {
            break;
        }
        let Some(end) = pos.checked_add(4).and_then(|s| s.checked_add(len)) else {
            break;
        };
        if end > b.len() {
            break; // incomplete record: nothing to emit
        }
        let payload = &b[pos + 4..end];
        let Some(frame) = stream.completing_frame(end) else {
            break;
        };
        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        match parse_message(payload) {
            Some(info) => {
                for f in build_fields(&info) {
                    ev.field(f.name, f.label, f.value, f.display);
                }
                ev.set_info(info_line(&info));
            }
            None => {
                ev.expert(Severity::Note, "Malformed", "Kerberos message malformed");
                ev.set_info("Kerberos (malformed)");
            }
        }
        out.push(ev);
        pos = end;
    }
}
