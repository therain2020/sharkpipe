//! WebSocket stream dissection (RFC 6455 frames after an HTTP 101 upgrade).

use super::data_display;
use crate::stream::{ByteStream, StreamEvent};
use crate::types::FieldValue;

const PROTO: &str = "websocket";
const NAME: &str = "WebSocket";

/// Dissect WebSocket frames. `c2s` / `s2c` start at the first WebSocket frame
/// byte (after the HTTP upgrade handshake).
pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_dir(c2s, out);
    dissect_dir(s2c, out);
}

fn emit_payload(ev: &mut StreamEvent, opcode: u64, data: &[u8]) {
    if opcode == 1 {
        if let Ok(s) = std::str::from_utf8(data) {
            let s = s.to_string();
            ev.field("websocket.payload", "Payload", FieldValue::Str(s.clone()), s);
            return;
        }
    }
    ev.field(
        "websocket.payload",
        "Payload",
        FieldValue::Bytes(data.to_vec()),
        data_display(data),
    );
}

fn message_info(opcode: u64, len: usize) -> String {
    let kind = if opcode == 1 { "text" } else { "binary" };
    format!("WebSocket {}, {} bytes", kind, len)
}

fn dissect_dir(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let bytes = &stream.bytes;
    let mut pos = 0usize;
    // Fragmented message in progress: (initial opcode, accumulated payload).
    let mut frag: Option<(u64, Vec<u8>)> = None;

    while pos + 2 <= bytes.len() {
        let b0 = bytes[pos];
        let b1 = bytes[pos + 1];
        let fin = b0 & 0x80 != 0;
        let opcode = (b0 & 0x0f) as u64;
        let masked = b1 & 0x80 != 0;
        let len7 = (b1 & 0x7f) as usize;

        let mut hdr = 2usize;
        let payload_len: usize = if len7 == 126 {
            if pos + 4 > bytes.len() {
                break;
            }
            hdr = 4;
            u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize
        } else if len7 == 127 {
            if pos + 10 > bytes.len() {
                break;
            }
            hdr = 10;
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&bytes[pos + 2..pos + 10]);
            let v = u64::from_be_bytes(arr);
            if v > usize::MAX as u64 {
                break;
            }
            v as usize
        } else {
            len7
        };

        let mask = if masked {
            if pos + hdr + 4 > bytes.len() {
                break;
            }
            let m = [
                bytes[pos + hdr],
                bytes[pos + hdr + 1],
                bytes[pos + hdr + 2],
                bytes[pos + hdr + 3],
            ];
            hdr += 4;
            Some(m)
        } else {
            None
        };

        let data_start = pos + hdr;
        let end = match data_start.checked_add(payload_len) {
            Some(e) if e <= bytes.len() => e,
            _ => break,
        };

        if !matches!(opcode, 0 | 1 | 2 | 8 | 9 | 10) {
            break;
        }

        let mut payload = bytes[data_start..end].to_vec();
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }

        let Some(frame) = stream.completing_frame(end) else {
            break;
        };

        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        ev.field(
            "websocket.fin",
            "FIN",
            FieldValue::Bool(fin),
            if fin { "True" } else { "False" },
        );
        ev.field(
            "websocket.opcode",
            "Opcode",
            FieldValue::U64(opcode),
            opcode.to_string(),
        );
        ev.field(
            "websocket.mask",
            "Mask",
            FieldValue::Bool(masked),
            if masked { "True" } else { "False" },
        );
        ev.field(
            "websocket.payload_len",
            "Payload Length",
            FieldValue::U64(payload_len as u64),
            payload_len.to_string(),
        );

        match opcode {
            0 => {
                if let Some((op, mut buf)) = frag.take() {
                    buf.extend_from_slice(&payload);
                    if fin {
                        emit_payload(&mut ev, op, &buf);
                        ev.set_info(message_info(op, buf.len()));
                    } else {
                        frag = Some((op, buf));
                        ev.set_info(format!("WebSocket continuation, {} bytes", payload_len));
                    }
                } else {
                    // Continuation without an opening data frame: expose raw bytes.
                    emit_payload(&mut ev, 2, &payload);
                    ev.set_info(format!("WebSocket continuation, {} bytes", payload_len));
                }
            }
            1 | 2 => {
                if fin {
                    emit_payload(&mut ev, opcode, &payload);
                    ev.set_info(message_info(opcode, payload.len()));
                } else {
                    ev.set_info(format!(
                        "WebSocket {}, {} bytes (fragmented)",
                        if opcode == 1 { "text" } else { "binary" },
                        payload_len
                    ));
                    frag = Some((opcode, payload));
                }
            }
            8 | 9 | 10 => {
                emit_payload(&mut ev, 2, &payload);
                let name = match opcode {
                    8 => "close",
                    9 => "ping",
                    _ => "pong",
                };
                ev.set_info(format!("WebSocket {}", name));
            }
            _ => {}
        }

        out.push(ev);
        pos = end;
    }
}
