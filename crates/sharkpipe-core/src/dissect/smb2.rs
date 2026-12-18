//! SMB2 stream dissection (NetBIOS session-service framing + SMB2 messages).

use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};

const PROTO: &str = "smb2";
const NAME: &str = "SMB2";

const SMB2_MAGIC: &[u8; 4] = &[0xFE, b'S', b'M', b'B'];
const SMB1_MAGIC: &[u8; 4] = &[0xFF, b'S', b'M', b'B'];

fn bstr(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// NetBIOS session-service header: 1-byte type 0x00 + 3-byte BE length,
/// followed by SMB2 (or SMB1) magic.
pub fn looks_like(p: &[u8]) -> bool {
    if p.len() < 8 || p[0] != 0x00 {
        return false;
    }
    let len = ((p[1] as usize) << 16) | ((p[2] as usize) << 8) | (p[3] as usize);
    if len < 4 {
        return false;
    }
    p.get(4..8) == Some(SMB2_MAGIC.as_slice()) || p.get(4..8) == Some(SMB1_MAGIC.as_slice())
}

pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_dir(c2s, out);
    dissect_dir(s2c, out);
}

fn dissect_dir(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let bytes = &stream.bytes;
    let mut pos = 0usize;
    while pos + 4 <= bytes.len() {
        // NetBIOS session message: type byte must be 0x00 (session message).
        if bytes[pos] != 0x00 {
            break;
        }
        let frame_len = ((bytes[pos + 1] as usize) << 16)
            | ((bytes[pos + 2] as usize) << 8)
            | (bytes[pos + 3] as usize);
        if frame_len == 0 {
            break;
        }
        let start = pos + 4;
        let end = match start.checked_add(frame_len) {
            Some(e) if e <= bytes.len() => e,
            _ => break, // incomplete tail
        };
        let Some(frame) = stream.completing_frame(end) else {
            break;
        };
        parse_frame(&bytes[start..end], frame, out);
        pos = end;
    }
}

fn cmd_name(cmd: u16) -> &'static str {
    match cmd {
        0 => "Negotiate",
        1 => "SessionSetup",
        2 => "Logoff",
        3 => "TreeConnect",
        4 => "TreeDisconnect",
        5 => "Create",
        6 => "Close",
        7 => "Flush",
        8 => "Read",
        9 => "Write",
        10 => "Lock",
        11 => "Ioctl",
        12 => "Cancel",
        13 => "Echo",
        14 => "QueryDirectory",
        15 => "ChangeNotify",
        16 => "QueryInfo",
        17 => "SetInfo",
        18 => "OplockBreak",
        _ => "Unknown",
    }
}

/// Parse one NetBIOS frame payload (may contain compound SMB2 messages chained
/// via `next_command`).
fn parse_frame(body: &[u8], frame: u32, out: &mut Vec<StreamEvent>) {
    let mut off = 0usize;
    let mut count = 0usize;
    while off < body.len() && count < 64 {
        let msg = &body[off..];
        if msg.get(0..4) != Some(SMB2_MAGIC.as_slice()) {
            if count == 0 && msg.get(0..4) == Some(SMB1_MAGIC.as_slice()) {
                let mut ev = StreamEvent::new(frame, PROTO, NAME);
                ev.expert(Severity::Note, "Protocol", "SMB1 message, not dissected");
                ev.set_info("SMB1 message (not dissected)");
                out.push(ev);
            }
            break;
        }
        if msg.len() < 64 {
            break; // truncated SMB2 header
        }
        parse_message(msg, frame, out);
        count += 1;
        let next = u32le(msg, 20).unwrap_or(0) as usize;
        if next < 64 {
            break;
        }
        match off.checked_add(next) {
            Some(o) if o < body.len() => off = o,
            _ => break,
        }
    }
}

fn parse_message(msg: &[u8], frame: u32, out: &mut Vec<StreamEvent>) {
    // Caller guarantees msg.len() >= 64.
    let status = u32le(msg, 8).unwrap_or(0);
    let cmd = u16le(msg, 12).unwrap_or(0);
    let flags = u32le(msg, 16).unwrap_or(0);
    let message_id = u64le(msg, 24).unwrap_or(0);
    let tid = u32le(msg, 36).unwrap_or(0) as u64;
    let session_id = u64le(msg, 40).unwrap_or(0);
    let is_response = flags & 0x01 != 0;
    let cname = cmd_name(cmd);
    let body = &msg[64..];

    let mut ev = StreamEvent::new(frame, PROTO, NAME);
    ev.field(
        "smb2.cmd",
        "Command",
        FieldValue::U64(cmd as u64),
        format!("{} ({})", cname, cmd),
    );
    if is_response {
        let st = format!("0x{:08X}", status);
        ev.field("smb2.status", "Status", FieldValue::Str(st.clone()), st);
    }
    ev.field(
        "smb2.flags.response",
        "Response",
        FieldValue::Bool(is_response),
        bstr(is_response),
    );
    ev.field(
        "smb2.message_id",
        "Message Id",
        FieldValue::U64(message_id),
        message_id.to_string(),
    );
    ev.field("smb2.tid", "Tree Id", FieldValue::U64(tid), tid.to_string());
    ev.field(
        "smb2.session_id",
        "Session Id",
        FieldValue::U64(session_id),
        format!("0x{:016X}", session_id),
    );

    // NEGOTIATE: dialect list (request) / selected dialect (response).
    if cmd == 0 {
        if let Some(d) = parse_dialect(body, is_response) {
            ev.field(
                "smb2.dialect",
                "Dialect",
                FieldValue::Str(d.clone()),
                d.clone(),
            );
        }
    }

    // CREATE request: filename (UTF-16LE) at NameOffset/NameLength.
    let mut filename: Option<String> = None;
    if cmd == 5 && !is_response && body.len() >= 48 {
        let name_off = u16le(body, 44).unwrap_or(0) as usize;
        let name_len = u16le(body, 46).unwrap_or(0) as usize;
        if name_len > 0 {
            if let Some(raw) = name_off
                .checked_add(name_len)
                .and_then(|e| msg.get(name_off..e))
            {
                let name = decode_utf16le(raw);
                if !name.is_empty() {
                    ev.field(
                        "smb2.filename",
                        "Filename",
                        FieldValue::Str(name.clone()),
                        name.clone(),
                    );
                    filename = Some(name);
                }
            }
        }
    }

    let info = if is_response {
        let mut s = format!("{} Response, status=0x{:08X}", cname, status);
        if let Some(d) = ev
            .layer
            .fields
            .iter()
            .find(|f| f.name == "smb2.dialect")
            .and_then(|f| f.value.as_str())
        {
            s.push_str(&format!(", dialect={}", d));
        }
        s
    } else {
        let mut s = format!("{} Request", cname);
        if let Some(f) = &filename {
            s.push_str(&format!(", name={}", f));
        } else if let Some(d) = ev
            .layer
            .fields
            .iter()
            .find(|f| f.name == "smb2.dialect")
            .and_then(|f| f.value.as_str())
        {
            s.push_str(&format!(", dialect={}", d));
        }
        s
    };
    ev.set_info(info);
    out.push(ev);
}

fn parse_dialect(body: &[u8], is_response: bool) -> Option<String> {
    if is_response {
        let d = u16le(body, 4)?;
        return Some(dialect_name(d));
    }
    // Request: DialectCount at offset 2, Dialects u16[] starting at offset 36.
    let count = u16le(body, 2)? as usize;
    if count == 0 || count > 64 {
        return None;
    }
    let mut best: Option<u16> = None;
    for i in 0..count {
        let Some(d) = u16le(body, 36 + i * 2) else {
            break;
        };
        best = Some(match best {
            Some(b) if b >= d => b,
            _ => d,
        });
    }
    best.map(dialect_name)
}

fn dialect_name(d: u16) -> String {
    match d {
        0x0202 => "2.0.2".to_string(),
        0x0210 => "2.1".to_string(),
        0x02FF => "2.2".to_string(),
        0x0300 => "3.0".to_string(),
        0x0302 => "3.0.2".to_string(),
        0x0311 => "3.1.1".to_string(),
        other => format!("0x{:04X}", other),
    }
}

fn decode_utf16le(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut s = String::new();
    for r in char::decode_utf16(units) {
        match r {
            Ok(c) => s.push(c),
            Err(_) => s.push('\u{FFFD}'),
        }
    }
    s
}
