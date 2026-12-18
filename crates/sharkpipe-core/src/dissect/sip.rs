//! SIP (RFC 3261) dissection — UDP datagrams (port 5060) and TCP streams.
//!
//! Start line + headers are parsed line-oriented. Requests yield `sip.method`
//! / `sip.request_uri`; responses yield `sip.response_code`; the From, To,
//! Call-ID and CSeq headers (case-insensitive) yield `sip.from`, `sip.to`,
//! `sip.call_id` and `sip.cseq`. TCP messages are framed with Content-Length
//! when present (bounded); an incomplete trailing message is treated as one
//! best-effort chunk.

use super::{data, Ctx, PacketBuilder};
use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};

const PROTO: &str = "sip";
const NAME: &str = "Session Initiation Protocol";
/// Upper bound on a single TCP message body accepted via Content-Length.
const MAX_TCP_BODY: usize = 4 * 1024 * 1024;

#[derive(Default, Debug)]
struct SipHeaders {
    from: Option<String>,
    to: Option<String>,
    call_id: Option<String>,
    cseq: Option<String>,
    content_length: Option<usize>,
}

#[derive(Debug)]
enum StartLine {
    Request { method: String, uri: String },
    Response { code: u64, reason: String },
}

struct SipField {
    name: &'static str,
    label: &'static str,
    value: FieldValue,
    display: String,
}

fn line_at(b: &[u8], pos: usize) -> Option<(usize, usize)> {
    if pos >= b.len() {
        return None;
    }
    match b[pos..].iter().position(|&c| c == b'\n') {
        Some(rel) => {
            let nl = pos + rel;
            let mut le = nl;
            if le > pos && b[le - 1] == b'\r' {
                le -= 1;
            }
            Some((le, nl + 1))
        }
        None => {
            let mut le = b.len();
            if le > pos && b[le - 1] == b'\r' {
                le -= 1;
            }
            Some((le, b.len()))
        }
    }
}

fn parse_start_line(line: &str) -> Option<StartLine> {
    let line = line.trim_end_matches('\r');
    if line.is_empty() {
        return None;
    }
    if line.starts_with("SIP/") {
        let mut it = line.splitn(3, ' ');
        let _version = it.next()?;
        let code_s = it.next()?;
        if code_s.len() != 3 || !code_s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let code = code_s.parse::<u64>().ok()?;
        let reason = it.next().unwrap_or("").trim().to_string();
        Some(StartLine::Response { code, reason })
    } else {
        let mut it = line.splitn(3, ' ');
        let method = it.next()?;
        let uri = it.next()?;
        let version = it.next()?;
        if method.is_empty() || uri.is_empty() || !version.starts_with("SIP/") {
            return None;
        }
        if !method.bytes().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    b'-' | b'.' | b'!' | b'%' | b'*' | b'_' | b'+' | b'`' | b'\'' | b'~'
                )
        }) {
            return None;
        }
        Some(StartLine::Request {
            method: method.to_string(),
            uri: uri.to_string(),
        })
    }
}

fn parse_header_line(line: &str, h: &mut SipHeaders) {
    let Some((name, value)) = line.split_once(':') else {
        return;
    };
    let name = name.trim().to_ascii_lowercase();
    let value = value.trim();
    match name.as_str() {
        "from" if h.from.is_none() => h.from = Some(value.to_string()),
        "to" if h.to.is_none() => h.to = Some(value.to_string()),
        "call-id" if h.call_id.is_none() => h.call_id = Some(value.to_string()),
        "cseq" if h.cseq.is_none() => h.cseq = Some(value.to_string()),
        "content-length" | "l" if h.content_length.is_none() => {
            h.content_length = value.parse::<usize>().ok();
        }
        _ => {}
    }
}

/// Parse header lines starting at `start`. Returns
/// (offset just past the blank line separator, saw_blank_line).
fn parse_headers(b: &[u8], start: usize, h: &mut SipHeaders) -> (usize, bool) {
    let mut pos = start;
    while pos < b.len() {
        let Some((le, nx)) = line_at(b, pos) else {
            break;
        };
        let line = &b[pos..le];
        if line.is_empty() {
            return (nx, true);
        }
        parse_header_line(&String::from_utf8_lossy(line), h);
        pos = nx;
    }
    (pos, false)
}

fn build_fields(start: &StartLine, h: &SipHeaders) -> Vec<SipField> {
    let mut fs = Vec::new();
    match start {
        StartLine::Request { method, uri } => {
            fs.push(SipField {
                name: "sip.method",
                label: "Method",
                value: FieldValue::Str(method.clone()),
                display: method.clone(),
            });
            fs.push(SipField {
                name: "sip.request_uri",
                label: "Request URI",
                value: FieldValue::Str(uri.clone()),
                display: uri.clone(),
            });
        }
        StartLine::Response { code, .. } => {
            fs.push(SipField {
                name: "sip.response_code",
                label: "Response Code",
                value: FieldValue::U64(*code),
                display: code.to_string(),
            });
        }
    }
    for (name, label, val) in [
        ("sip.from", "From", &h.from),
        ("sip.to", "To", &h.to),
        ("sip.call_id", "Call-ID", &h.call_id),
        ("sip.cseq", "CSeq", &h.cseq),
    ] {
        if let Some(v) = val {
            fs.push(SipField {
                name,
                label,
                value: FieldValue::Str(v.clone()),
                display: v.clone(),
            });
        }
    }
    fs
}

fn info_string(start: &StartLine) -> String {
    match start {
        StartLine::Request { method, uri } => format!("Request: {} {}", method, uri),
        StartLine::Response { code, reason } => {
            if reason.is_empty() {
                format!("Status: {}", code)
            } else {
                format!("Status: {} {}", code, reason)
            }
        }
    }
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let p = &frame[off..end];
    let Some((start_end, after_start)) = line_at(p, 0) else {
        data::dissect(ctx, frame, off, b);
        return;
    };
    let start_text = String::from_utf8_lossy(&p[..start_end]);
    let Some(start) = parse_start_line(&start_text) else {
        data::dissect(ctx, frame, off, b);
        return;
    };
    let mut h = SipHeaders::default();
    let _ = parse_headers(p, after_start, &mut h);

    b.layer(PROTO, NAME, off, end);
    for f in build_fields(&start, &h) {
        b.field(f.name, f.label, f.value, f.display);
    }
    b.set_info(info_string(&start));
}

pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_dir(c2s, out);
    dissect_dir(s2c, out);
}

fn dissect_dir(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let b = &stream.bytes;
    let mut pos = 0usize;
    while pos < b.len() {
        let Some((start_end, after_start)) = line_at(b, pos) else {
            break;
        };
        let start_text = String::from_utf8_lossy(&b[pos..start_end]);
        let Some(start) = parse_start_line(&start_text) else {
            break; // not a SIP message: stop this direction
        };
        let mut h = SipHeaders::default();
        let (header_end, saw_blank) = parse_headers(b, after_start, &mut h);
        let body_len = if saw_blank {
            match h.content_length {
                Some(n) if n <= MAX_TCP_BODY => n,
                _ => 0,
            }
        } else {
            0
        };
        let msg_end = if saw_blank {
            match header_end.checked_add(body_len) {
                Some(e) if e <= b.len() => e,
                // Incomplete body (or overflow): wait, nothing to emit.
                _ => break,
            }
        } else {
            // No header terminator: treat the remainder as one best-effort chunk.
            b.len()
        };
        let Some(frame) = stream.completing_frame(msg_end) else {
            break;
        };
        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        for f in build_fields(&start, &h) {
            ev.field(f.name, f.label, f.value, f.display);
        }
        if !saw_blank {
            ev.expert(
                Severity::Note,
                "Malformed",
                "SIP message headers incomplete",
            );
        }
        ev.set_info(info_string(&start));
        out.push(ev);
        pos = msg_end;
    }
}
