//! Redis RESP2 stream dissection.
//!
//! Client messages (RESP arrays or inline commands) become `redis` events with
//! `redis.command` / `redis.args` / `redis.db`. Server replies are parsed to
//! advance the stream but only error replies (`-...`) are emitted, carrying
//! `redis.error`.

use crate::stream::{ByteStream, StreamEvent};
use crate::types::FieldValue;

const PROTO: &str = "redis";
const NAME: &str = "Redis RESP";
/// Arguments longer than this are truncated with an ellipsis.
const MAX_ARGS_CHARS: usize = 512;
/// Nesting limit for RESP arrays.
const MAX_DEPTH: usize = 8;

enum Resp {
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(Option<Vec<u8>>),
    Array(Vec<Resp>),
}

enum Parsed {
    Done(usize, Resp),
    Stop,
}

fn find_crlf(b: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i + 1 < b.len() {
        if b[i] == b'\r' && b[i + 1] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_int(s: &[u8]) -> Option<i64> {
    let st = std::str::from_utf8(s).ok()?;
    if st.is_empty() {
        return None;
    }
    st.parse::<i64>().ok()
}

fn is_resp_prefix(b: u8) -> bool {
    matches!(b, b'*' | b'$' | b'+' | b'-' | b':')
}

fn parse_value(b: &[u8], pos: usize, depth: usize) -> Parsed {
    if pos >= b.len() || depth > MAX_DEPTH {
        return Parsed::Stop;
    }
    match b[pos] {
        b'*' => {
            let Some(le) = find_crlf(b, pos + 1) else {
                return Parsed::Stop;
            };
            let Some(n) = parse_int(&b[pos + 1..le]) else {
                return Parsed::Stop;
            };
            let p = le + 2;
            if n < 0 {
                return Parsed::Done(p, Resp::Array(Vec::new())); // null array
            }
            let n = n as usize;
            if n > 1_000_000 {
                return Parsed::Stop;
            }
            let mut items = Vec::with_capacity(n.min(64));
            let mut p = p;
            for _ in 0..n {
                match parse_value(b, p, depth + 1) {
                    Parsed::Done(np, v) => {
                        items.push(v);
                        p = np;
                    }
                    Parsed::Stop => return Parsed::Stop,
                }
            }
            Parsed::Done(p, Resp::Array(items))
        }
        b'$' => {
            let Some(le) = find_crlf(b, pos + 1) else {
                return Parsed::Stop;
            };
            let Some(n) = parse_int(&b[pos + 1..le]) else {
                return Parsed::Stop;
            };
            let p = le + 2;
            if n < 0 {
                return Parsed::Done(p, Resp::Bulk(None)); // null bulk
            }
            let n = n as usize;
            if n > 64 * 1024 * 1024 {
                return Parsed::Stop;
            }
            let Some(end) = p.checked_add(n) else {
                return Parsed::Stop;
            };
            if end + 2 > b.len() {
                return Parsed::Stop;
            }
            Parsed::Done(end + 2, Resp::Bulk(Some(b[p..end].to_vec())))
        }
        b'+' => {
            let Some(le) = find_crlf(b, pos + 1) else {
                return Parsed::Stop;
            };
            Parsed::Done(
                le + 2,
                Resp::Simple(String::from_utf8_lossy(&b[pos + 1..le]).into_owned()),
            )
        }
        b'-' => {
            let Some(le) = find_crlf(b, pos + 1) else {
                return Parsed::Stop;
            };
            Parsed::Done(
                le + 2,
                Resp::Error(String::from_utf8_lossy(&b[pos + 1..le]).into_owned()),
            )
        }
        b':' => {
            let Some(le) = find_crlf(b, pos + 1) else {
                return Parsed::Stop;
            };
            let Some(n) = parse_int(&b[pos + 1..le]) else {
                return Parsed::Stop;
            };
            Parsed::Done(le + 2, Resp::Int(n))
        }
        _ => Parsed::Stop,
    }
}

fn resp_to_string(r: &Resp) -> String {
    match r {
        Resp::Simple(s) => s.clone(),
        Resp::Error(s) => s.clone(),
        Resp::Int(i) => i.to_string(),
        Resp::Bulk(None) => String::new(),
        Resp::Bulk(Some(v)) => String::from_utf8_lossy(v).into_owned(),
        Resp::Array(items) => items
            .iter()
            .map(resp_to_string)
            .collect::<Vec<_>>()
            .join(" "),
    }
}

fn truncate_args(s: &str) -> String {
    if s.chars().count() <= MAX_ARGS_CHARS {
        return s.to_string();
    }
    let mut out: String = s.chars().take(MAX_ARGS_CHARS).collect();
    out.push('\u{2026}');
    out
}

pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_commands(c2s, out);
    dissect_replies(s2c, out);
}

fn dissect_commands(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let b = &stream.bytes;
    let mut pos = 0usize;
    while pos < b.len() {
        let (parts, next): (Vec<String>, usize) = if is_resp_prefix(b[pos]) {
            match parse_value(b, pos, 0) {
                Parsed::Done(np, Resp::Array(items)) => (
                    items.iter().map(resp_to_string).collect::<Vec<_>>(),
                    np,
                ),
                Parsed::Done(np, other) => (vec![resp_to_string(&other)], np),
                Parsed::Stop => break,
            }
        } else {
            // Inline command: one line of space-separated arguments.
            let Some(le) = find_crlf(b, pos) else {
                break;
            };
            let line = String::from_utf8_lossy(&b[pos..le]);
            let parts: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
            (parts, le + 2)
        };
        if parts.is_empty() || parts[0].is_empty() {
            pos = next;
            continue;
        }
        let cmd = parts[0].to_ascii_uppercase();
        let args = &parts[1..];
        let Some(frame) = stream.completing_frame(next) else {
            break;
        };
        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        ev.field(
            "redis.command",
            "Command",
            FieldValue::Str(cmd.clone()),
            cmd.clone(),
        );
        let joined = args.join(" ");
        let shown = truncate_args(&joined);
        if !shown.is_empty() {
            ev.field(
                "redis.args",
                "Arguments",
                FieldValue::Str(shown.clone()),
                shown.clone(),
            );
        }
        if cmd == "SELECT" {
            if let Some(n) = args.first().and_then(|a| a.trim().parse::<u64>().ok()) {
                ev.field("redis.db", "Database", FieldValue::U64(n), n.to_string());
            }
        }
        let info = if shown.is_empty() {
            cmd.clone()
        } else {
            format!("{} {}", cmd, shown)
        };
        ev.set_info(info);
        out.push(ev);
        pos = next;
    }
}

fn dissect_replies(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let b = &stream.bytes;
    let mut pos = 0usize;
    while pos < b.len() {
        if !is_resp_prefix(b[pos]) {
            break; // server replies are always typed RESP values
        }
        let Parsed::Done(next, val) = parse_value(b, pos, 0) else {
            break;
        };
        if let Resp::Error(msg) = &val {
            let Some(frame) = stream.completing_frame(next) else {
                break;
            };
            let mut ev = StreamEvent::new(frame, PROTO, NAME);
            ev.field(
                "redis.error",
                "Error",
                FieldValue::Str(msg.clone()),
                msg.clone(),
            );
            ev.set_info(format!("Error: {}", msg));
            out.push(ev);
        }
        pos = next;
    }
}
