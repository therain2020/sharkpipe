//! PostgreSQL v3 stream dissection (startup packet + typed messages).

use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};

const PROTO: &str = "pgsql";
const NAME: &str = "PostgreSQL";

const PROTOCOL_V3: u32 = 196_608; // 3.0
const SSL_REQUEST: u32 = 80_877_103;
const CANCEL_REQUEST: u32 = 80_877_102;
const GSSENC_REQUEST: u32 = 80_877_104;

fn u32be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Frontend (client) message type bytes.
fn is_frontend_type(t: u8) -> bool {
    matches!(
        t,
        b'Q' | b'P' | b'B' | b'D' | b'E' | b'C' | b'S' | b'F' | b'X' | b'd' | b'c' | b'f' | b'p'
            | b'H'
    )
}

/// Backend (server) message type bytes.
fn is_backend_type(t: u8) -> bool {
    matches!(
        t,
        b'R' | b'S'
            | b'K'
            | b'Z'
            | b'T'
            | b'D'
            | b'C'
            | b'E'
            | b'N'
            | b'I'
            | b'A'
            | b'1'
            | b'2'
            | b'3'
            | b't'
            | b'G'
            | b'H'
            | b'W'
            | b'd'
            | b'c'
            | b's'
            | b'n'
            | b'V'
    )
}

fn type_name(t: u8, is_client: bool) -> &'static str {
    match t {
        b'Q' => "SimpleQuery",
        b'P' => "Parse",
        b'B' => "Bind",
        b'D' => {
            if is_client {
                "Describe"
            } else {
                "DataRow"
            }
        }
        b'E' => {
            if is_client {
                "Execute"
            } else {
                "ErrorResponse"
            }
        }
        b'C' => {
            if is_client {
                "Close"
            } else {
                "CommandComplete"
            }
        }
        b'S' => {
            if is_client {
                "Sync"
            } else {
                "ParameterStatus"
            }
        }
        b'F' => "FunctionCall",
        b'X' => "Terminate",
        b'd' => "CopyData",
        b'c' => "CopyDone",
        b'f' => "CopyFail",
        b'p' => "PasswordMessage",
        b'H' => {
            if is_client {
                "Flush"
            } else {
                "CopyOutResponse"
            }
        }
        b'R' => "Authentication",
        b'K' => "BackendKeyData",
        b'Z' => "ReadyForQuery",
        b'T' => "RowDescription",
        b'N' => "NoticeResponse",
        b'I' => "EmptyQueryResponse",
        b'A' => "NotificationResponse",
        b'1' => "ParseComplete",
        b'2' => "BindComplete",
        b'3' => "CloseComplete",
        b't' => "ParameterDescription",
        b'G' => "CopyInResponse",
        b'W' => "CopyBothResponse",
        b's' => "PortalSuspended",
        b'n' => "NoData",
        b'V' => "NegotiateProtocolVersion",
        _ => "Unknown",
    }
}

pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_client(c2s, out);
    dissect_server(s2c, out);
}

/// Read a NUL-terminated string starting at `off`; returns (text, next offset
/// after the NUL). None if no NUL inside the slice.
fn cstr(b: &[u8], off: usize) -> Option<(String, usize)> {
    if off >= b.len() {
        return None;
    }
    let rel = b[off..].iter().position(|&c| c == 0)?;
    let s = String::from_utf8_lossy(&b[off..off + rel]).into_owned();
    Some((s, off + rel + 1))
}

fn dissect_client(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let b = &stream.bytes;
    let mut pos = 0usize;

    // Startup packet (no type byte): u32 BE length + u32 protocol/request code.
    // The length prefix is small, so a startup packet always starts with 0x00.
    if b.len() >= 8 && b[0] == 0 {
        let len = u32be(b, 0).unwrap_or(0) as usize;
        let code = u32be(b, 4).unwrap_or(0);
        let plausible = code == PROTOCOL_V3
            || code == SSL_REQUEST
            || code == CANCEL_REQUEST
            || code == GSSENC_REQUEST
            || (code >> 16) == 3;
        if plausible && len >= 8 {
            if len > b.len() {
                return; // incomplete startup packet (truncated tail)
            }
            if let Some(frame) = stream.completing_frame(len) {
                if let Some(ev) = startup_event(&b[..len], code, frame) {
                    out.push(ev);
                }
            }
            pos = len;
        }
    }

    dissect_typed(b, pos, stream, true, out);
}

fn startup_event(pkt: &[u8], code: u32, frame: u32) -> Option<StreamEvent> {
    let len = pkt.len() as u64;
    let mut ev = StreamEvent::new(frame, PROTO, NAME);
    ev.field(
        "pgsql.length",
        "Length",
        FieldValue::U64(len),
        len.to_string(),
    );
    match code {
        SSL_REQUEST => {
            ev.field(
                "pgsql.type",
                "Type",
                FieldValue::Str("SSLRequest".to_string()),
                "SSLRequest",
            );
            ev.set_info("SSLRequest");
        }
        GSSENC_REQUEST => {
            ev.field(
                "pgsql.type",
                "Type",
                FieldValue::Str("GSSENCRequest".to_string()),
                "GSSENCRequest",
            );
            ev.set_info("GSSENCRequest");
        }
        CANCEL_REQUEST => {
            ev.field(
                "pgsql.type",
                "Type",
                FieldValue::Str("CancelRequest".to_string()),
                "CancelRequest",
            );
            ev.set_info("CancelRequest");
        }
        v if (v >> 16) == 3 => {
            ev.field(
                "pgsql.type",
                "Type",
                FieldValue::Str("Startup".to_string()),
                "Startup",
            );
            let mut user: Option<String> = None;
            let mut db: Option<String> = None;
            let mut off = 8usize;
            while off < pkt.len() {
                let Some((k, next)) = cstr(pkt, off) else {
                    break;
                };
                if k.is_empty() {
                    break;
                }
                let Some((val, next2)) = cstr(pkt, next) else {
                    break;
                };
                match k.as_str() {
                    "user" if user.is_none() => user = Some(val),
                    "database" if db.is_none() => db = Some(val),
                    _ => {}
                }
                off = next2;
            }
            let mut info = String::from("Startup");
            if let Some(u) = &user {
                ev.field(
                    "pgsql.user",
                    "User",
                    FieldValue::Str(u.clone()),
                    u.clone(),
                );
                info.push_str(&format!(" user={}", u));
            }
            if let Some(d) = &db {
                ev.field(
                    "pgsql.database",
                    "Database",
                    FieldValue::Str(d.clone()),
                    d.clone(),
                );
                info.push_str(&format!(" database={}", d));
            }
            ev.set_info(info);
        }
        _ => return None,
    }
    Some(ev)
}

fn dissect_server(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_typed(&stream.bytes, 0, stream, false, out);
}

fn dissect_typed(
    b: &[u8],
    mut pos: usize,
    stream: &ByteStream,
    is_client: bool,
    out: &mut Vec<StreamEvent>,
) {
    while pos < b.len() {
        if pos + 5 > b.len() {
            return; // incomplete header
        }
        let ty = b[pos];
        let known = if is_client {
            is_frontend_type(ty)
        } else {
            is_backend_type(ty)
        };
        if !known {
            // Unrecognized type byte (e.g. TLS ciphertext after SSLRequest):
            // emit one note and stop this direction.
            let Some(frame) = stream.completing_frame((pos + 5).min(b.len())) else {
                return;
            };
            let mut ev = StreamEvent::new(frame, PROTO, NAME);
            ev.expert(
                Severity::Note,
                "Protocol",
                "Unrecognized PostgreSQL message type",
            );
            out.push(ev);
            return;
        }
        let len = match u32be(b, pos + 1) {
            Some(v) => v as usize,
            None => return,
        };
        if len < 4 {
            return; // malformed length
        }
        let end = match pos.checked_add(1).and_then(|p| p.checked_add(len)) {
            Some(e) if e <= b.len() => e,
            _ => return, // incomplete message (truncated tail)
        };
        let payload = &b[pos + 5..end];
        let Some(frame) = stream.completing_frame(end) else {
            return;
        };
        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        let tystr = (ty as char).to_string();
        ev.field(
            "pgsql.type",
            "Type",
            FieldValue::Str(tystr.clone()),
            tystr,
        );
        ev.field(
            "pgsql.length",
            "Length",
            FieldValue::U64(len as u64),
            len.to_string(),
        );
        let tname = type_name(ty, is_client);
        let info = if ty == b'Q' && is_client {
            let text = payload.strip_suffix(&[0]).unwrap_or(payload);
            let q = String::from_utf8_lossy(text).into_owned();
            ev.field(
                "pgsql.query",
                "Query",
                FieldValue::Str(q.clone()),
                q.clone(),
            );
            if q.is_empty() {
                "SimpleQuery".to_string()
            } else {
                format!("SimpleQuery: {}", q)
            }
        } else if ty == b'E' && !is_client {
            if let Some(msg) = error_message(payload) {
                ev.expert(
                    Severity::Note,
                    "Protocol",
                    &format!("PostgreSQL error: {}", msg),
                );
                format!("ErrorResponse: {}", msg)
            } else {
                "ErrorResponse".to_string()
            }
        } else {
            tname.to_string()
        };
        ev.set_info(info);
        out.push(ev);
        pos = end;
    }
}

/// Extract the 'M' (message) field from an ErrorResponse/NoticeResponse body:
/// sequence of (u8 type, cstring value) terminated by a zero byte.
fn error_message(payload: &[u8]) -> Option<String> {
    let mut off = 0usize;
    while off < payload.len() {
        let ftype = payload[off];
        off += 1;
        if ftype == 0 {
            break;
        }
        let (val, next) = cstr(payload, off)?;
        off = next;
        if ftype == b'M' {
            return Some(val);
        }
    }
    None
}
