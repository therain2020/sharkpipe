//! MySQL protocol stream dissection (4-byte packet framing, server handshake
//! v10, client handshake response, and command packets).

use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};

const PROTO: &str = "mysql";
const NAME: &str = "MySQL Protocol";

const HANDSHAKE_V10: u8 = 0x0a;
const MAX_PACKET: usize = 0x00ff_ffff;

const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;

/// Parse a MySQL packet at `pos`: 3-byte LE length + 1-byte sequence id + payload.
/// Returns (end offset, payload length, sequence id, payload).
fn next_packet(b: &[u8], pos: usize) -> Option<(usize, usize, u8, &[u8])> {
    if pos + 4 > b.len() {
        return None;
    }
    let len = (b[pos] as usize) | ((b[pos + 1] as usize) << 8) | ((b[pos + 2] as usize) << 16);
    if len == MAX_PACKET {
        return None; // multi-packet payload (>16MB): not supported
    }
    let seq = b[pos + 3];
    let start = pos + 4;
    let end = start.checked_add(len)?;
    if end > b.len() {
        return None; // incomplete packet
    }
    Some((end, len, seq, &b[start..end]))
}

fn command_name(cmd: u8) -> Option<&'static str> {
    Some(match cmd {
        0x00 => "COM_SLEEP",
        0x01 => "COM_QUIT",
        0x02 => "COM_INIT_DB",
        0x03 => "COM_QUERY",
        0x04 => "COM_FIELD_LIST",
        0x05 => "COM_CREATE_DB",
        0x06 => "COM_DROP_DB",
        0x07 => "COM_REFRESH",
        0x08 => "COM_SHUTDOWN",
        0x09 => "COM_STATISTICS",
        0x0a => "COM_PROCESS_INFO",
        0x0b => "COM_CONNECT",
        0x0c => "COM_PROCESS_KILL",
        0x0d => "COM_DEBUG",
        0x0e => "COM_PING",
        0x0f => "COM_TIME",
        0x10 => "COM_DELAYED_INSERT",
        0x11 => "COM_CHANGE_USER",
        0x12 => "COM_BINLOG_DUMP",
        0x13 => "COM_TABLE_DUMP",
        0x14 => "COM_CONNECT_OUT",
        0x15 => "COM_REGISTER_SLAVE",
        0x16 => "COM_STMT_PREPARE",
        0x17 => "COM_STMT_EXECUTE",
        0x18 => "COM_STMT_SEND_LONG_DATA",
        0x19 => "COM_STMT_CLOSE",
        0x1a => "COM_STMT_RESET",
        0x1b => "COM_SET_OPTION",
        0x1c => "COM_STMT_FETCH",
        0x1d => "COM_DAEMON",
        0x1e => "COM_BINLOG_DUMP_GTID",
        0x1f => "COM_RESET_CONNECTION",
        0x20 => "COM_CLONE",
        _ => return None,
    })
}

pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    let handshake_seen = dissect_server(s2c, out);
    dissect_client(c2s, handshake_seen, out);
}

/// Scan for the server handshake (protocol version 10) in the server's first
/// packet. Returns true when found.
fn dissect_server(stream: &ByteStream, out: &mut Vec<StreamEvent>) -> bool {
    let b = &stream.bytes;
    let mut pos = 0usize;
    let mut handshake_seen = false;
    while let Some((end, len, seq, payload)) = next_packet(b, pos) {
        let Some(frame) = stream.completing_frame(end) else {
            break;
        };
        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        ev.field(
            "mysql.packet_length",
            "Packet Length",
            FieldValue::U64(len as u64),
            len.to_string(),
        );
        ev.field(
            "mysql.packet_number",
            "Packet Number",
            FieldValue::U64(seq as u64),
            seq.to_string(),
        );
        if payload.first() == Some(&0xff) {
            let (code, msg) = parse_err(payload);
            ev.set_info(format!("ERR {} {}", code, msg));
            ev.expert(
                Severity::Note,
                "Protocol",
                &format!("MySQL error {}: {}", code, msg),
            );
        } else if pos == 0 && payload.first() == Some(&HANDSHAKE_V10) {
            handshake_seen = true;
            let version = cstr(payload, 1).map(|(s, _)| s).unwrap_or_default();
            ev.set_info(format!("Server Greeting, version={}", version));
        } else {
            ev.set_info(format!("Server response ({} bytes)", len));
        }
        out.push(ev);
        pos = end;
    }
    handshake_seen
}

fn parse_err(payload: &[u8]) -> (u16, String) {
    let code = if payload.len() >= 3 {
        u16::from_le_bytes([payload[1], payload[2]])
    } else {
        0
    };
    let msg = if payload.len() >= 9 && payload[3] == b'#' {
        &payload[9..]
    } else if payload.len() >= 3 {
        &payload[3..]
    } else {
        &[][..]
    };
    (code, String::from_utf8_lossy(msg).trim().to_string())
}

fn dissect_client(stream: &ByteStream, handshake_seen: bool, out: &mut Vec<StreamEvent>) {
    let b = &stream.bytes;
    let mut pos = 0usize;
    let mut first = true;
    while let Some((end, len, seq, payload)) = next_packet(b, pos) {
        let Some(frame) = stream.completing_frame(end) else {
            break;
        };
        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        ev.field(
            "mysql.packet_length",
            "Packet Length",
            FieldValue::U64(len as u64),
            len.to_string(),
        );
        ev.field(
            "mysql.packet_number",
            "Packet Number",
            FieldValue::U64(seq as u64),
            seq.to_string(),
        );
        if first && handshake_seen {
            first = false;
            parse_handshake_response(payload, &mut ev);
        } else {
            first = false;
            match payload.first() {
                None => ev.set_info("Empty packet"),
                Some(&cmd) => match command_name(cmd) {
                    Some(name) => {
                        ev.field(
                            "mysql.command",
                            "Command",
                            FieldValue::U64(cmd as u64),
                            format!("{} ({})", name, cmd),
                        );
                        match cmd {
                            0x03 => {
                                let q = String::from_utf8_lossy(&payload[1..]).into_owned();
                                ev.field(
                                    "mysql.query",
                                    "Query",
                                    FieldValue::Str(q.clone()),
                                    q.clone(),
                                );
                                ev.set_info(format!("COM_QUERY: {}", q));
                            }
                            0x02 => {
                                let db = String::from_utf8_lossy(&payload[1..]).into_owned();
                                ev.field(
                                    "mysql.db",
                                    "Database",
                                    FieldValue::Str(db.clone()),
                                    db.clone(),
                                );
                                ev.set_info(format!("COM_INIT_DB {}", db));
                            }
                            _ => ev.set_info(name.to_string()),
                        }
                    }
                    None => ev.set_info(format!("MySQL packet ({} bytes)", len)),
                },
            }
        }
        out.push(ev);
        pos = end;
    }
}

fn parse_handshake_response(payload: &[u8], ev: &mut StreamEvent) {
    if payload.len() < 4 {
        ev.set_info("Handshake Response");
        return;
    }
    let caps = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let mut off = 4usize;
    if caps & CLIENT_PROTOCOL_41 != 0 {
        off += 4 + 1 + 23; // max packet size + charset + 23-byte filler
    } else {
        off += 4; // max packet size (3) + charset (1)
    }
    let (user, next) = match cstr(payload, off) {
        Some((u, n)) => (Some(u), n),
        None => (None, payload.len()),
    };
    let mut p = next;
    if caps & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
        if let Some((l, n)) = read_lenenc(payload, p) {
            p = n.saturating_add(l);
        }
    } else if caps & CLIENT_SECURE_CONNECTION != 0 {
        if p < payload.len() {
            let l = payload[p] as usize;
            p = p.saturating_add(1).saturating_add(l);
        }
    } else if let Some((_, n)) = cstr(payload, p) {
        p = n; // NUL-terminated auth response
    }
    let db = if caps & CLIENT_CONNECT_WITH_DB != 0 && p < payload.len() {
        cstr(payload, p).map(|(d, _)| d)
    } else {
        None
    };

    let mut info = String::from("Handshake Response");
    if let Some(u) = &user {
        ev.field(
            "mysql.user",
            "User",
            FieldValue::Str(u.clone()),
            u.clone(),
        );
        if !u.is_empty() {
            info.push_str(&format!(" user={}", u));
        }
    }
    if let Some(d) = &db {
        ev.field("mysql.db", "Database", FieldValue::Str(d.clone()), d.clone());
        if !d.is_empty() {
            info.push_str(&format!(" db={}", d));
        }
    }
    ev.set_info(info);
}

/// NUL-terminated string. Returns (text, offset after the NUL).
fn cstr(b: &[u8], off: usize) -> Option<(String, usize)> {
    if off >= b.len() {
        return None;
    }
    let rel = b[off..].iter().position(|&c| c == 0)?;
    Some((String::from_utf8_lossy(&b[off..off + rel]).into_owned(), off + rel + 1))
}

/// Length-encoded integer. Returns (value, offset after the encoding).
fn read_lenenc(b: &[u8], off: usize) -> Option<(usize, usize)> {
    let first = *b.get(off)?;
    match first {
        0..=0xfa => Some((first as usize, off + 1)),
        0xfc => {
            let s = b.get(off + 1..off + 3)?;
            Some((u16::from_le_bytes([s[0], s[1]]) as usize, off + 3))
        }
        0xfd => {
            let s = b.get(off + 1..off + 4)?;
            Some((
                (s[0] as usize) | ((s[1] as usize) << 8) | ((s[2] as usize) << 16),
                off + 4,
            ))
        }
        0xfe => {
            let s = b.get(off + 1..off + 9)?;
            let v = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
            Some((v as usize, off + 9))
        }
        _ => None,
    }
}
