//! HTTP/2 stream dissection (RFC 7540 frame layer + RFC 7541 HPACK).
//!
//! Frames from both directions of a TCP flow are parsed independently; each
//! direction owns its own HPACK decoder (dynamic table).

use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};
use std::collections::VecDeque;
use std::sync::OnceLock;

const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_PRIORITY: u8 = 0x2;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PUSH_PROMISE: u8 = 0x5;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FRAME_CONTINUATION: u8 = 0x9;

const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

const PROTOCOL: &str = "http2";
const LAYER_NAME: &str = "HTTP/2";

/// Dissect an HTTP/2 connection (h2c preface or decrypted TLS with ALPN h2).
pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_direction(c2s, out);
    dissect_direction(s2c, out);
}

/// Per-stream view of one HTTP/2 direction (used by higher-level dissectors
/// such as gRPC): decoded headers and the byte ranges of DATA payloads.
#[derive(Debug, Clone, Default)]
pub struct H2StreamView {
    pub streamid: u32,
    /// Header fields received on this stream in this direction, in order
    /// (request headers, response headers, trailers, ...).
    pub headers: Vec<(String, String)>,
    /// DATA payload byte ranges `(start, end)` within the direction's
    /// `ByteStream` (padding excluded), in stream order.
    pub data: Vec<(usize, usize)>,
}

/// Re-walk the HTTP/2 frames of one direction and collect decoded headers and
/// DATA payload ranges per stream id. Streams are returned ordered by stream
/// id. Undecodable header blocks are skipped silently.
pub fn collect_streams(stream: &ByteStream) -> Vec<H2StreamView> {
    use std::collections::BTreeMap;

    let bytes = stream.bytes.as_slice();
    let mut offset = if bytes.starts_with(CLIENT_PREFACE) {
        CLIENT_PREFACE.len()
    } else {
        0
    };
    let mut decoder = HpackDecoder::new();
    let mut pending: Option<(u32, Vec<u8>)> = None;
    let mut map: BTreeMap<u32, H2StreamView> = BTreeMap::new();

    while offset + 9 <= bytes.len() {
        let length = ((bytes[offset] as usize) << 16)
            | ((bytes[offset + 1] as usize) << 8)
            | bytes[offset + 2] as usize;
        let ftype = bytes[offset + 3];
        let flags = bytes[offset + 4];
        let streamid = (((bytes[offset + 5] & 0x7f) as u32) << 24)
            | ((bytes[offset + 6] as u32) << 16)
            | ((bytes[offset + 7] as u32) << 8)
            | bytes[offset + 8] as u32;
        let payload_start = offset + 9;
        let Some(payload_end) = payload_start.checked_add(length).filter(|&e| e <= bytes.len())
        else {
            break;
        };
        let payload = &bytes[payload_start..payload_end];

        if let Some((sid, mut block)) = pending.take() {
            if ftype == FRAME_CONTINUATION && streamid == sid {
                block.extend_from_slice(payload);
                if flags & FLAG_END_HEADERS != 0 {
                    let (hs, _) = decoder.decode_partial(&block);
                    map.entry(sid)
                        .or_insert_with(|| H2StreamView {
                            streamid: sid,
                            ..Default::default()
                        })
                        .headers
                        .extend(hs);
                } else {
                    pending = Some((sid, block));
                }
                offset = payload_end;
                continue;
            }
            let (hs, _) = decoder.decode_partial(&block);
            map.entry(sid)
                .or_insert_with(|| H2StreamView {
                    streamid: sid,
                    ..Default::default()
                })
                .headers
                .extend(hs);
        }

        match ftype {
            FRAME_DATA => {
                let mut data_start = payload_start;
                let mut data_end = payload_end;
                if flags & FLAG_PADDED != 0 {
                    if payload.is_empty() {
                        data_end = data_start;
                    } else {
                        let pad = payload[0] as usize;
                        if 1 + pad > payload.len() {
                            data_end = data_start;
                        } else {
                            data_start = payload_start + 1;
                            data_end = payload_end - pad;
                        }
                    }
                }
                if data_end > data_start {
                    map.entry(streamid)
                        .or_insert_with(|| H2StreamView {
                            streamid,
                            ..Default::default()
                        })
                        .data
                        .push((data_start, data_end));
                }
            }
            FRAME_HEADERS => {
                if let Ok((s, e)) = strip_header_payload(ftype, flags, payload) {
                    let block = payload[s..e].to_vec();
                    if flags & FLAG_END_HEADERS != 0 {
                        let (hs, _) = decoder.decode_partial(&block);
                        map.entry(streamid)
                            .or_insert_with(|| H2StreamView {
                                streamid,
                                ..Default::default()
                            })
                            .headers
                            .extend(hs);
                    } else {
                        pending = Some((streamid, block));
                    }
                }
            }
            _ => {}
        }
        offset = payload_end;
    }

    if let Some((sid, block)) = pending {
        let (hs, _) = decoder.decode_partial(&block);
        map.entry(sid)
            .or_insert_with(|| H2StreamView {
                streamid: sid,
                ..Default::default()
            })
            .headers
            .extend(hs);
    }

    map.into_values().collect()
}

struct PendingHeaders {
    ftype: u8,
    flags: u8,
    streamid: u32,
    length: usize,
    block: Vec<u8>,
    /// Stream offset just past the last byte of the accumulated header block.
    block_end_offset: usize,
}

fn frame_type_name(t: u8) -> &'static str {
    match t {
        FRAME_DATA => "DATA",
        FRAME_HEADERS => "HEADERS",
        FRAME_PRIORITY => "PRIORITY",
        FRAME_RST_STREAM => "RST_STREAM",
        FRAME_SETTINGS => "SETTINGS",
        FRAME_PUSH_PROMISE => "PUSH_PROMISE",
        FRAME_PING => "PING",
        FRAME_GOAWAY => "GOAWAY",
        FRAME_WINDOW_UPDATE => "WINDOW_UPDATE",
        FRAME_CONTINUATION => "CONTINUATION",
        _ => "UNKNOWN",
    }
}

fn setting_name(id: u64) -> &'static str {
    match id {
        1 => "HEADER_TABLE_SIZE",
        2 => "ENABLE_PUSH",
        3 => "MAX_CONCURRENT_STREAMS",
        4 => "INITIAL_WINDOW_SIZE",
        5 => "MAX_FRAME_SIZE",
        6 => "MAX_HEADER_LIST_SIZE",
        _ => "UNKNOWN",
    }
}

fn status_phrase(status: &str) -> Option<&'static str> {
    Some(match status {
        "100" => "Continue",
        "101" => "Switching Protocols",
        "103" => "Early Hints",
        "200" => "OK",
        "201" => "Created",
        "202" => "Accepted",
        "203" => "Non-Authoritative Information",
        "204" => "No Content",
        "205" => "Reset Content",
        "206" => "Partial Content",
        "300" => "Multiple Choices",
        "301" => "Moved Permanently",
        "302" => "Found",
        "303" => "See Other",
        "304" => "Not Modified",
        "307" => "Temporary Redirect",
        "308" => "Permanent Redirect",
        "400" => "Bad Request",
        "401" => "Unauthorized",
        "403" => "Forbidden",
        "404" => "Not Found",
        "405" => "Method Not Allowed",
        "406" => "Not Acceptable",
        "408" => "Request Timeout",
        "409" => "Conflict",
        "410" => "Gone",
        "411" => "Length Required",
        "413" => "Payload Too Large",
        "414" => "URI Too Long",
        "415" => "Unsupported Media Type",
        "416" => "Range Not Satisfiable",
        "418" => "I'm a teapot",
        "426" => "Upgrade Required",
        "429" => "Too Many Requests",
        "500" => "Internal Server Error",
        "501" => "Not Implemented",
        "502" => "Bad Gateway",
        "503" => "Service Unavailable",
        "504" => "Gateway Timeout",
        "505" => "HTTP Version Not Supported",
        _ => return None,
    })
}

fn dissect_direction(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let bytes = stream.bytes.as_slice();
    let mut offset = if bytes.starts_with(CLIENT_PREFACE) {
        CLIENT_PREFACE.len()
    } else {
        0
    };
    let mut decoder = HpackDecoder::new();
    let mut pending: Option<PendingHeaders> = None;

    while offset < bytes.len() {
        if bytes.len() - offset < 9 {
            let msg = format!(
                "HTTP/2 frame parse error: truncated frame header at offset {}",
                offset
            );
            let frame = stream.completing_frame(bytes.len()).unwrap_or(0);
            let mut ev = StreamEvent::new(frame, PROTOCOL, LAYER_NAME);
            ev.expert(Severity::Note, "Malformed", &msg);
            ev.set_info(msg);
            out.push(ev);
            return;
        }
        let length = ((bytes[offset] as usize) << 16)
            | ((bytes[offset + 1] as usize) << 8)
            | bytes[offset + 2] as usize;
        let ftype = bytes[offset + 3];
        let flags = bytes[offset + 4];
        let streamid = (((bytes[offset + 5] & 0x7f) as u32) << 24)
            | ((bytes[offset + 6] as u32) << 16)
            | ((bytes[offset + 7] as u32) << 8)
            | bytes[offset + 8] as u32;
        let payload_start = offset + 9;
        let Some(payload_end) = payload_start.checked_add(length).filter(|&e| e <= bytes.len()) else {
            let msg = format!(
                "HTTP/2 frame parse error: truncated frame payload (type {}, length {}, offset {})",
                ftype, length, offset
            );
            let frame = stream.completing_frame(bytes.len()).unwrap_or(0);
            let mut ev = StreamEvent::new(frame, PROTOCOL, LAYER_NAME);
            ev.expert(Severity::Note, "Malformed", &msg);
            ev.set_info(msg);
            out.push(ev);
            return;
        };
        let payload = &bytes[payload_start..payload_end];
        let frame_end = stream.completing_frame(payload_end).unwrap_or(0);

        // A header block waiting for CONTINUATION frames on the same stream.
        if let Some(mut p) = pending.take() {
            if ftype == FRAME_CONTINUATION && streamid == p.streamid {
                let mut cev = base_event(frame_end, ftype, flags, streamid, length);
                cev.set_info("CONTINUATION");
                out.push(cev);
                p.block.extend_from_slice(payload);
                p.block_end_offset = payload_end;
                if flags & FLAG_END_HEADERS != 0 {
                    finish_headers(stream, &mut decoder, p, out, false);
                } else {
                    pending = Some(p);
                }
                offset = payload_end;
                continue;
            }
            // Interrupted header block (next frame is not a CONTINUATION for it).
            finish_headers(stream, &mut decoder, p, out, true);
        }

        match ftype {
            FRAME_DATA => {
                let mut ev = base_event(frame_end, ftype, flags, streamid, length);
                let mut data_len = payload.len();
                if flags & FLAG_PADDED != 0 {
                    if payload.is_empty() {
                        ev.expert(Severity::Note, "Malformed", "HTTP/2 DATA frame missing pad length");
                        data_len = 0;
                    } else {
                        let pad = payload[0] as usize;
                        if 1 + pad > payload.len() {
                            ev.expert(
                                Severity::Note,
                                "Malformed",
                                "HTTP/2 DATA padding exceeds payload",
                            );
                            data_len = 0;
                        } else {
                            data_len = payload.len() - 1 - pad;
                        }
                    }
                }
                ev.field(
                    "http2.data.len",
                    "Data Length",
                    FieldValue::U64(data_len as u64),
                    data_len.to_string(),
                );
                ev.set_info(format!("DATA[{}] len={}", streamid, data_len));
                out.push(ev);
            }
            FRAME_HEADERS | FRAME_PUSH_PROMISE => match strip_header_payload(ftype, flags, payload)
            {
                Ok((start_rel, end_rel)) => {
                    let block_end_offset = payload_start + end_rel;
                    let p = PendingHeaders {
                        ftype,
                        flags,
                        streamid,
                        length,
                        block: payload[start_rel..end_rel].to_vec(),
                        block_end_offset,
                    };
                    if flags & FLAG_END_HEADERS != 0 {
                        finish_headers(stream, &mut decoder, p, out, false);
                    } else {
                        pending = Some(p);
                    }
                }
                Err(e) => {
                    let mut ev = base_event(frame_end, ftype, flags, streamid, length);
                    ev.expert(
                        Severity::Note,
                        "Malformed",
                        &format!("HTTP/2 frame parse error: {}", e),
                    );
                    ev.set_info(frame_type_name(ftype));
                    out.push(ev);
                }
            },
            FRAME_CONTINUATION => {
                let mut ev = base_event(frame_end, ftype, flags, streamid, length);
                ev.expert(
                    Severity::Note,
                    "Malformed",
                    "HTTP/2 unexpected CONTINUATION frame",
                );
                ev.set_info("CONTINUATION");
                out.push(ev);
            }
            FRAME_SETTINGS => {
                let mut ev = base_event(frame_end, ftype, flags, streamid, length);
                if flags & FLAG_ACK != 0 {
                    if !payload.is_empty() {
                        ev.expert(
                            Severity::Note,
                            "Malformed",
                            "HTTP/2 SETTINGS ACK frame with non-empty payload",
                        );
                    }
                } else {
                    if payload.len() % 6 != 0 {
                        ev.expert(
                            Severity::Note,
                            "Malformed",
                            "HTTP/2 SETTINGS payload length not a multiple of 6",
                        );
                    }
                    for chunk in payload.chunks_exact(6) {
                        let id = u16::from_be_bytes([chunk[0], chunk[1]]) as u64;
                        let value = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]])
                            as u64;
                        ev.field(
                            "http2.settings.id",
                            "Setting ID",
                            FieldValue::U64(id),
                            format!("{} ({})", setting_name(id), id),
                        );
                        ev.field(
                            "http2.settings.value",
                            "Setting Value",
                            FieldValue::U64(value),
                            value.to_string(),
                        );
                    }
                }
                ev.set_info("SETTINGS");
                out.push(ev);
            }
            FRAME_PRIORITY | FRAME_RST_STREAM | FRAME_PING | FRAME_GOAWAY
            | FRAME_WINDOW_UPDATE => {
                let mut ev = base_event(frame_end, ftype, flags, streamid, length);
                ev.set_info(frame_type_name(ftype));
                out.push(ev);
            }
            other => {
                let mut ev = base_event(frame_end, ftype, flags, streamid, length);
                ev.set_info(format!("UNKNOWN({})", other));
                out.push(ev);
            }
        }
        offset = payload_end;
    }

    if let Some(p) = pending {
        finish_headers(stream, &mut decoder, p, out, true);
    }
}

fn base_event(frame: u32, ftype: u8, flags: u8, streamid: u32, length: usize) -> StreamEvent {
    let mut ev = StreamEvent::new(frame, PROTOCOL, LAYER_NAME);
    ev.field(
        "http2.type",
        "Type",
        FieldValue::U64(ftype as u64),
        format!("{} ({})", frame_type_name(ftype), ftype),
    );
    let flags_hex = format!("0x{:x}", flags);
    ev.field(
        "http2.flags",
        "Flags",
        FieldValue::Str(flags_hex.clone()),
        flags_hex,
    );
    ev.field(
        "http2.streamid",
        "Stream ID",
        FieldValue::U64(streamid as u64),
        streamid.to_string(),
    );
    ev.field(
        "http2.length",
        "Length",
        FieldValue::U64(length as u64),
        length.to_string(),
    );
    ev
}

/// Strip PADDED/PRIORITY/PUSH_PROMISE prefixes, returning `(start, end)` of the
/// header block fragment inside the payload.
fn strip_header_payload(ftype: u8, flags: u8, payload: &[u8]) -> Result<(usize, usize), String> {
    let mut pos = 0usize;
    let mut pad_len = 0usize;
    if flags & FLAG_PADDED != 0 {
        if payload.is_empty() {
            return Err("PADDED frame missing pad length".to_string());
        }
        pad_len = payload[0] as usize;
        pos = 1;
    }
    if ftype == FRAME_HEADERS && flags & FLAG_PRIORITY != 0 {
        if pos + 5 > payload.len() {
            return Err("HEADERS frame missing priority fields".to_string());
        }
        pos += 5;
    }
    if ftype == FRAME_PUSH_PROMISE {
        if pos + 4 > payload.len() {
            return Err("PUSH_PROMISE frame missing promised stream id".to_string());
        }
        pos += 4;
    }
    if pos + pad_len > payload.len() {
        return Err(format!(
            "padding ({}) exceeds payload ({})",
            pad_len,
            payload.len()
        ));
    }
    let end = payload.len() - pad_len;
    if end < pos {
        return Err("payload shorter than header fields".to_string());
    }
    Ok((pos, end))
}

fn finish_headers(
    stream: &ByteStream,
    decoder: &mut HpackDecoder,
    p: PendingHeaders,
    out: &mut Vec<StreamEvent>,
    interrupted: bool,
) {
    let frame = stream.completing_frame(p.block_end_offset).unwrap_or(0);
    let mut ev = base_event(frame, p.ftype, p.flags, p.streamid, p.length);
    let (headers, err) = decoder.decode_partial(&p.block);
    emit_header_fields(&mut ev, &headers, p.ftype, p.streamid);
    if let Some(e) = err {
        ev.expert(
            Severity::Note,
            "Malformed",
            &format!("HPACK decode error: {}", e),
        );
    }
    if interrupted {
        ev.expert(
            Severity::Note,
            "Malformed",
            "HTTP/2 header block incomplete (missing CONTINUATION)",
        );
    }
    out.push(ev);
}

fn emit_header_fields(ev: &mut StreamEvent, headers: &[(String, String)], ftype: u8, streamid: u32) {
    let mut method: Option<String> = None;
    let mut path: Option<String> = None;
    let mut scheme: Option<String> = None;
    let mut authority: Option<String> = None;
    let mut status: Option<String> = None;

    for (name, value) in headers {
        let field_name = match name.as_str() {
            ":method" => {
                method = Some(value.clone());
                "http2.headers.method"
            }
            ":path" => {
                path = Some(value.clone());
                "http2.headers.path"
            }
            ":scheme" => {
                scheme = Some(value.clone());
                "http2.headers.scheme"
            }
            ":authority" => {
                authority = Some(value.clone());
                "http2.headers.authority"
            }
            ":status" => {
                status = Some(value.clone());
                "http2.headers.status"
            }
            _ => {
                ev.field(
                    "http2.header.name",
                    "Header Name",
                    FieldValue::Str(name.clone()),
                    name.clone(),
                );
                ev.field(
                    "http2.header.value",
                    "Header Value",
                    FieldValue::Str(value.clone()),
                    value.clone(),
                );
                continue;
            }
        };
        ev.field(
            field_name,
            match field_name {
                "http2.headers.method" => "Method",
                "http2.headers.path" => "Path",
                "http2.headers.scheme" => "Scheme",
                "http2.headers.authority" => "Authority",
                _ => "Status",
            },
            FieldValue::Str(value.clone()),
            value.clone(),
        );
    }

    let prefix = if ftype == FRAME_PUSH_PROMISE {
        "PUSH_PROMISE"
    } else {
        "HEADERS"
    };
    let info = if let Some(m) = method {
        let p = path.as_deref().unwrap_or("");
        let url = match (scheme.as_deref(), authority.as_deref()) {
            (Some(s), Some(a)) => format!("{}://{}{}", s, a, p),
            (_, Some(a)) => format!("{}{}", a, p),
            (_, None) => p.to_string(),
        };
        if url.is_empty() {
            format!("{}[{}] {}", prefix, streamid, m)
        } else {
            format!("{}[{}] {} {}", prefix, streamid, m, url)
        }
    } else if let Some(st) = status {
        match status_phrase(&st) {
            Some(phrase) => format!("{}[{}] {} {}", prefix, streamid, st, phrase),
            None => format!("{}[{}] status {}", prefix, streamid, st),
        }
    } else {
        format!("{}[{}]", prefix, streamid)
    };
    ev.set_info(info);
}

// ---------- HPACK (RFC 7541) ----------

const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// RFC 7541 Appendix B Huffman code: `(code aligned to LSB, bit length)` for
/// symbols 0..=255 and EOS (256).
const HUFFMAN_CODES: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

struct HuffTrie {
    child: Vec<[i32; 2]>,
    sym: Vec<i16>,
}

fn huff_trie() -> &'static HuffTrie {
    static TRIE: OnceLock<HuffTrie> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut child: Vec<[i32; 2]> = vec![[-1, -1]];
        let mut sym: Vec<i16> = vec![-1];
        for (s, &(code, len)) in HUFFMAN_CODES.iter().enumerate() {
            let mut node = 0usize;
            for i in (0..len).rev() {
                let bit = ((code >> i) & 1) as usize;
                if child[node][bit] == -1 {
                    let next = child.len();
                    child.push([-1, -1]);
                    sym.push(-1);
                    child[node][bit] = next as i32;
                }
                node = child[node][bit] as usize;
            }
            sym[node] = s as i16;
        }
        HuffTrie { child, sym }
    })
}

/// Decode an HPACK Huffman-coded string (RFC 7541 Section 5.2). Trailing
/// padding (up to 7 bits) must correspond to the MSB prefix of EOS.
pub fn huffman_decode(data: &[u8]) -> Result<String, String> {
    let trie = huff_trie();
    let mut out: Vec<u8> = Vec::new();
    let mut node = 0usize;
    let mut pending_bits: u32 = 0;
    let mut pending_len: u32 = 0;
    for &byte in data {
        for i in (0..8).rev() {
            let bit = ((byte >> i) & 1) as usize;
            pending_bits = (pending_bits << 1) | bit as u32;
            pending_len += 1;
            let next = trie.child[node][bit];
            if next < 0 {
                return Err("invalid Huffman code".to_string());
            }
            node = next as usize;
            let s = trie.sym[node];
            if s >= 0 {
                if s == 256 {
                    return Err("EOS symbol in Huffman string".to_string());
                }
                out.push(s as u8);
                node = 0;
                pending_bits = 0;
                pending_len = 0;
            }
        }
    }
    if node != 0 {
        // Trailing padding: at most 7 bits, all ones (EOS MSB prefix).
        if pending_len > 7 || pending_bits != (1u32 << pending_len) - 1 {
            return Err("invalid Huffman padding".to_string());
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

const MAX_TABLE_SIZE_LIMIT: usize = 1 << 20;

/// HPACK decoder with its own dynamic table (RFC 7541).
#[derive(Debug, Clone)]
pub struct HpackDecoder {
    dynamic: VecDeque<(String, String)>,
    size: usize,
    max_size: usize,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl HpackDecoder {
    pub fn new() -> Self {
        HpackDecoder {
            dynamic: VecDeque::new(),
            size: 0,
            max_size: 4096,
        }
    }

    /// Set the maximum dynamic table size (as negotiated by SETTINGS_HEADER_TABLE_SIZE).
    pub fn set_max_table_size(&mut self, size: usize) {
        self.max_size = size;
        self.evict_to(size);
    }

    pub fn max_table_size(&self) -> usize {
        self.max_size
    }

    pub fn dynamic_table_size(&self) -> usize {
        self.size
    }

    /// Dynamic table entries, most recently inserted first.
    pub fn dynamic_table(&self) -> Vec<(String, String)> {
        self.dynamic.iter().cloned().collect()
    }

    /// Decode a complete header block.
    pub fn decode(&mut self, block: &[u8]) -> Result<Vec<(String, String)>, String> {
        let (headers, err) = self.decode_partial(block);
        match err {
            Some(e) => Err(e),
            None => Ok(headers),
        }
    }

    /// Decode a header block, returning any headers decoded before an error.
    fn decode_partial(&mut self, block: &[u8]) -> (Vec<(String, String)>, Option<String>) {
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut pos = 0usize;
        while pos < block.len() {
            match self.decode_one(block, &mut pos, !headers.is_empty()) {
                Ok(Some(h)) => headers.push(h),
                Ok(None) => {}
                Err(e) => return (headers, Some(e)),
            }
        }
        (headers, None)
    }

    fn decode_one(
        &mut self,
        block: &[u8],
        pos: &mut usize,
        headers_emitted: bool,
    ) -> Result<Option<(String, String)>, String> {
        if *pos >= block.len() {
            return Err("truncated header block".to_string());
        }
        let b = block[*pos];
        if b & 0x80 != 0 {
            // Indexed Header Field (7-bit index)
            let idx = decode_int(block, pos, 7)?;
            Ok(Some(self.lookup(idx)?))
        } else if b & 0x40 != 0 {
            // Literal Header Field with Incremental Indexing (6-bit name index)
            let name_idx = decode_int(block, pos, 6)?;
            let name = self.lookup_name_or_literal(block, pos, name_idx)?;
            let value = decode_string(block, pos)?;
            self.insert(name.clone(), value.clone());
            Ok(Some((name, value)))
        } else if b & 0xe0 == 0x20 {
            // Dynamic Table Size Update (5-bit prefix)
            if headers_emitted {
                return Err("dynamic table size update after header fields".to_string());
            }
            let new_size = decode_int(block, pos, 5)?;
            if new_size as usize > MAX_TABLE_SIZE_LIMIT {
                return Err(format!("dynamic table size update too large ({})", new_size));
            }
            self.set_max_table_size(new_size as usize);
            Ok(None)
        } else {
            // Literal without Indexing (0000) / Never Indexed (0001), 4-bit name index
            let name_idx = decode_int(block, pos, 4)?;
            let name = self.lookup_name_or_literal(block, pos, name_idx)?;
            let value = decode_string(block, pos)?;
            Ok(Some((name, value)))
        }
    }

    fn lookup_name_or_literal(
        &self,
        block: &[u8],
        pos: &mut usize,
        name_idx: u64,
    ) -> Result<String, String> {
        if name_idx == 0 {
            decode_string(block, pos)
        } else {
            Ok(self.lookup(name_idx)?.0)
        }
    }

    fn lookup(&self, index: u64) -> Result<(String, String), String> {
        if index == 0 {
            return Err("invalid header index 0".to_string());
        }
        let idx = index as usize;
        if idx <= STATIC_TABLE.len() {
            let (n, v) = STATIC_TABLE[idx - 1];
            return Ok((n.to_string(), v.to_string()));
        }
        let di = idx - STATIC_TABLE.len() - 1;
        match self.dynamic.get(di) {
            Some((n, v)) => Ok((n.clone(), v.clone())),
            None => Err(format!("header index {} out of range", index)),
        }
    }

    fn insert(&mut self, name: String, value: String) {
        let entry_size = name.len() + value.len() + 32;
        if entry_size > self.max_size {
            self.dynamic.clear();
            self.size = 0;
            return;
        }
        self.evict_to(self.max_size - entry_size);
        self.dynamic.push_front((name, value));
        self.size += entry_size;
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            match self.dynamic.pop_back() {
                Some((n, v)) => self.size -= n.len() + v.len() + 32,
                None => {
                    self.size = 0;
                    break;
                }
            }
        }
    }
}

/// Decode an HPACK integer with an `prefix_bits`-wide prefix starting at `*pos`.
fn decode_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<u64, String> {
    if *pos >= buf.len() {
        return Err("truncated integer".to_string());
    }
    let mask = (1u16 << prefix_bits) - 1;
    let mut val = (buf[*pos] as u64) & mask as u64;
    *pos += 1;
    if val < mask as u64 {
        return Ok(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err("truncated integer".to_string());
        }
        let b = buf[*pos];
        *pos += 1;
        if shift >= 63 {
            return Err("integer overflow".to_string());
        }
        let add = ((b & 0x7f) as u64) << shift;
        val = val
            .checked_add(add)
            .ok_or_else(|| "integer overflow".to_string())?;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    Ok(val)
}

/// Decode an HPACK string literal (H bit + 7-bit length + bytes).
fn decode_string(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    if *pos >= buf.len() {
        return Err("truncated string literal".to_string());
    }
    let huffman = buf[*pos] & 0x80 != 0;
    let len = decode_int(buf, pos, 7)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| "string literal length overflow".to_string())?;
    if end > buf.len() {
        return Err("truncated string literal".to_string());
    }
    let bytes = &buf[*pos..end];
    *pos = end;
    if huffman {
        huffman_decode(bytes)
    } else {
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
}
