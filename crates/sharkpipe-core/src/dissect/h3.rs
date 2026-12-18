//! HTTP/3 (RFC 9114) frame parsing over reassembled QUIC streams.
//!
//! Each QUIC stream carries one of:
//! - bidirectional request/response streams: sequences of HTTP/3 frames
//!   (DATA 0x0, HEADERS 0x1, ...);
//! - unidirectional streams, prefixed with a stream type varint: control
//!   stream (0x00) carrying SETTINGS/GOAWAY/MAX_PUSH_ID/CANCEL_PUSH frames,
//!   push stream (0x01, followed by a Push ID) carrying PUSH_PROMISE frames,
//!   QPACK encoder stream (0x02) carrying encoder instructions that feed the
//!   connection's dynamic table, and the QPACK decoder stream (0x03) whose
//!   acknowledgement instructions are ignored by a passive observer.
//!
//! `process_stream` is incremental: it consumes only complete HTTP/3 frames /
//! QPACK instructions and leaves partial data buffered (the caller retries
//! once more stream bytes are reassembled). Unknown frame types stop parsing
//! of the affected stream with a Note; the connection's other streams continue.

use super::qpack;

pub const FRAME_DATA: u64 = 0x0;
pub const FRAME_HEADERS: u64 = 0x1;
pub const FRAME_CANCEL_PUSH: u64 = 0x3;
pub const FRAME_SETTINGS: u64 = 0x4;
pub const FRAME_PUSH_PROMISE: u64 = 0x5;
pub const FRAME_GOAWAY: u64 = 0x7;
pub const FRAME_MAX_PUSH_ID: u64 = 0xd;

pub const STREAM_CONTROL: u64 = 0x00;
pub const STREAM_PUSH: u64 = 0x01;
pub const STREAM_QPACK_ENCODER: u64 = 0x02;
pub const STREAM_QPACK_DECODER: u64 = 0x03;

pub fn frame_type_name(t: u64) -> String {
    match t {
        FRAME_DATA => "DATA".to_string(),
        FRAME_HEADERS => "HEADERS".to_string(),
        FRAME_CANCEL_PUSH => "CANCEL_PUSH".to_string(),
        FRAME_SETTINGS => "SETTINGS".to_string(),
        FRAME_PUSH_PROMISE => "PUSH_PROMISE".to_string(),
        FRAME_GOAWAY => "GOAWAY".to_string(),
        FRAME_MAX_PUSH_ID => "MAX_PUSH_ID".to_string(),
        other => format!("0x{:x}", other),
    }
}

pub fn stream_type_name(t: u64) -> &'static str {
    match t {
        STREAM_CONTROL => "control",
        STREAM_PUSH => "push",
        STREAM_QPACK_ENCODER => "qpack-encoder",
        STREAM_QPACK_DECODER => "qpack-decoder",
        _ => "unknown",
    }
}

fn known_frame_type(t: u64) -> bool {
    matches!(
        t,
        FRAME_DATA
            | FRAME_HEADERS
            | FRAME_CANCEL_PUSH
            | FRAME_SETTINGS
            | FRAME_PUSH_PROMISE
            | FRAME_GOAWAY
            | FRAME_MAX_PUSH_ID
    )
}

/// QUIC variable-length integer (RFC 9000 §16), used for HTTP/3 frame types,
/// lengths and stream types.
fn read_varint(d: &[u8], pos: usize) -> Option<(u64, usize)> {
    let b0 = *d.get(pos)?;
    let len = 1usize << (b0 >> 6);
    let end = pos.checked_add(len)?;
    if end > d.len() {
        return None;
    }
    let mut v = (b0 & 0x3f) as u64;
    for i in 1..len {
        v = (v << 8) | d[pos + i] as u64;
    }
    Some((v, len))
}

/// Connection-level HTTP/3 + QPACK state. One dynamic table per peer
/// (each endpoint's QPACK encoder has its own encoder stream).
#[derive(Debug, Clone, Default)]
pub struct ConnH3 {
    /// Dynamic table fed by the client's QPACK encoder stream.
    pub qpack_client: qpack::DynamicTable,
    /// Dynamic table fed by the server's QPACK encoder stream.
    pub qpack_server: qpack::DynamicTable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum StreamKind {
    #[default]
    Unclassified,
    Bidi,
    Control,
    Push,
    QpackEncoder,
    QpackDecoder,
    Ignored,
}

/// Per-QUIC-stream HTTP/3 parser state.
#[derive(Debug, Clone, Default)]
pub struct StreamH3 {
    kind: StreamKind,
    /// Number of stream bytes already consumed (always at a frame/instruction
    /// boundary for frame streams).
    parsed: usize,
    error_reported: bool,
}

/// One decoded HTTP/3 frame.
#[derive(Debug, Clone, Default)]
pub struct H3FrameOut {
    pub stream_id: u64,
    pub frame_type: u64,
    pub frame_length: u64,
    /// Decoded header fields for HEADERS / PUSH_PROMISE frames (lowercase names,
    /// `:method`, `:path`, ...).
    pub headers: Vec<(String, String)>,
    /// Expert Note messages (QPACK dynamic references that could not be
    /// resolved, malformed frames, ...).
    pub notes: Vec<String>,
    pub info: Option<String>,
}

/// Read a complete HTTP/3 frame at `pos`: (type, length, payload_start,
/// payload_end). Returns None if the header or payload is not yet complete.
fn read_frame(data: &[u8], pos: usize) -> Option<(u64, u64, usize, usize)> {
    let (ftype, n1) = read_varint(data, pos)?;
    let (flen, n2) = read_varint(data, pos.checked_add(n1)?)?;
    let pstart = pos.checked_add(n1)?.checked_add(n2)?;
    let plen = usize::try_from(flen).ok()?;
    let pend = pstart.checked_add(plen)?;
    if pend > data.len() {
        return None;
    }
    Some((ftype, flen, pstart, pend))
}

fn headers_info(headers: &[(String, String)], stream_id: u64) -> String {
    let find = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    if let (Some(method), Some(path)) = (find(":method"), find(":path")) {
        let scheme = find(":scheme").unwrap_or("https");
        let authority = find(":authority").or_else(|| find("host")).unwrap_or("");
        return format!(
            "HEADERS[{}] {} {}://{}{}",
            stream_id, method, scheme, authority, path
        );
    }
    if let Some(status) = find(":status") {
        return format!("HEADERS[{}] :status={}", stream_id, status);
    }
    format!("HEADERS[{}] ({} fields)", stream_id, headers.len())
}

fn default_info(fo: &H3FrameOut) -> String {
    match fo.frame_type {
        FRAME_DATA => format!("DATA[{}] len={}", fo.stream_id, fo.frame_length),
        FRAME_HEADERS => format!("HEADERS[{}] len={}", fo.stream_id, fo.frame_length),
        FRAME_SETTINGS => format!("SETTINGS len={}", fo.frame_length),
        _ => format!(
            "{}[{}] len={}",
            frame_type_name(fo.frame_type),
            fo.stream_id,
            fo.frame_length
        ),
    }
}

/// Decode a field section against both peers' dynamic tables, preferring the
/// table of the stream initiator (requests on client-initiated streams) and
/// falling back to the other peer's table (responses on the same stream).
fn decode_best(conn: &ConnH3, stream_id: u64, payload: &[u8]) -> qpack::FieldSection {
    let (primary, secondary) = if stream_id & 0x01 == 0 {
        (&conn.qpack_client, &conn.qpack_server)
    } else {
        (&conn.qpack_server, &conn.qpack_client)
    };
    let score = |fs: &qpack::FieldSection| fs.unresolved + if fs.error.is_some() { 1000 } else { 0 };
    let a = qpack::decode_field_section(primary, payload);
    if score(&a) == 0 {
        return a;
    }
    let b = qpack::decode_field_section(secondary, payload);
    if score(&b) < score(&a) {
        b
    } else {
        a
    }
}

fn apply_field_section(fo: &mut H3FrameOut, fs: qpack::FieldSection, stream_id: u64) {
    fo.headers = fs.headers;
    if let Some(e) = &fs.error {
        fo.notes.push(format!(
            "QPACK field section error on stream {}: {}",
            stream_id, e
        ));
    } else if fs.unresolved > 0 {
        fo.notes.push(format!(
            "QPACK field section on stream {} references unavailable dynamic table entries ({} field line(s) skipped)",
            stream_id, fs.unresolved
        ));
    } else if fs.blocked {
        fo.notes.push(format!(
            "QPACK field section on stream {} requires {} dynamic table insertions not yet seen (static fields decoded)",
            stream_id, fs.required_insert_count
        ));
    }
    fo.info = Some(headers_info(&fo.headers, stream_id));
}

/// Feed newly reassembled stream bytes into the HTTP/3 parser for stream
/// `stream_id` (using the full contiguous stream buffer `data`). Returns one
/// [`H3FrameOut`] per HTTP/3 frame that completed since the previous call.
pub fn process_stream(
    conn: &mut ConnH3,
    st: &mut StreamH3,
    stream_id: u64,
    data: &[u8],
) -> Vec<H3FrameOut> {
    let mut out = Vec::new();

    if st.kind == StreamKind::Unclassified {
        if stream_id & 0x02 == 0 {
            // Bidirectional stream (client- or server-initiated).
            st.kind = StreamKind::Bidi;
        } else {
            // Unidirectional stream: first varint is the stream type.
            match read_varint(data, 0) {
                Some((t, n)) => {
                    st.kind = match t {
                        STREAM_CONTROL => StreamKind::Control,
                        STREAM_PUSH => StreamKind::Push,
                        STREAM_QPACK_ENCODER => StreamKind::QpackEncoder,
                        STREAM_QPACK_DECODER => StreamKind::QpackDecoder,
                        _ => StreamKind::Ignored,
                    };
                    st.parsed = n;
                    if st.kind == StreamKind::Push {
                        // Push ID varint follows the stream type (RFC 9114 §4.6).
                        match read_varint(data, n) {
                            Some((_pid, m)) => st.parsed = n + m,
                            None => return out, // wait for the Push ID
                        }
                    }
                }
                None => return out, // wait for the stream type varint
            }
        }
    }

    match st.kind {
        StreamKind::Ignored | StreamKind::Unclassified => {}
        StreamKind::QpackEncoder => {
            let table = if stream_id & 0x01 == 0 {
                &mut conn.qpack_client
            } else {
                &mut conn.qpack_server
            };
            let mut pos = st.parsed;
            // On a malformed instruction the table stops advancing; further
            // bytes are ignored rather than desynchronising the parser.
            if qpack::process_encoder_instructions(table, data, &mut pos).is_ok() {
                st.parsed = pos;
            } else {
                st.kind = StreamKind::Ignored;
                st.parsed = data.len();
            }
        }
        StreamKind::QpackDecoder => {
            // Decoder instructions only acknowledge field sections; a passive
            // observer has nothing to keep.
            st.parsed = data.len();
        }
        StreamKind::Bidi | StreamKind::Control | StreamKind::Push => loop {
            let Some((ftype, flen, pstart, pend)) = read_frame(data, st.parsed) else {
                break;
            };
            if !known_frame_type(ftype) {
                if !st.error_reported {
                    st.error_reported = true;
                    out.push(H3FrameOut {
                        stream_id,
                        frame_type: ftype,
                        frame_length: flen,
                        headers: Vec::new(),
                        notes: vec![format!(
                            "HTTP/3: unknown frame type 0x{:x} on stream {}; not dissected further",
                            ftype, stream_id
                        )],
                        info: Some(format!(
                            "{}[{}] len={}",
                            frame_type_name(ftype),
                            stream_id,
                            flen
                        )),
                    });
                }
                st.kind = StreamKind::Ignored;
                st.parsed = pend;
                break;
            }
            let payload = &data[pstart..pend];
            let mut fo = H3FrameOut {
                stream_id,
                frame_type: ftype,
                frame_length: flen,
                ..Default::default()
            };
            match ftype {
                FRAME_HEADERS => {
                    let fs = decode_best(conn, stream_id, payload);
                    apply_field_section(&mut fo, fs, stream_id);
                }
                FRAME_PUSH_PROMISE => {
                    // Payload: Push ID varint followed by an encoded field section.
                    match read_varint(payload, 0) {
                        Some((_pid, n)) => {
                            let fs = decode_best(conn, stream_id, &payload[n..]);
                            apply_field_section(&mut fo, fs, stream_id);
                        }
                        None => fo
                            .notes
                            .push(format!("HTTP/3 PUSH_PROMISE on stream {} truncated", stream_id)),
                    }
                }
                FRAME_SETTINGS | FRAME_GOAWAY | FRAME_MAX_PUSH_ID | FRAME_CANCEL_PUSH
                | FRAME_DATA => {}
                _ => {}
            }
            if fo.info.is_none() {
                fo.info = Some(default_info(&fo));
            }
            st.parsed = pend;
            out.push(fo);
        },
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h3_frame(ftype: u64, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.push(ftype as u8);
        v.push(payload.len() as u8);
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn incremental_frame_parsing_waits_for_complete_frames() {
        let mut conn = ConnH3::default();
        let mut st = StreamH3::default();
        let mut data = h3_frame(FRAME_DATA, b"hello");
        // First half of the frame: nothing emitted yet.
        let partial = data[..3].to_vec();
        let outs = process_stream(&mut conn, &mut st, 0, &partial);
        assert!(outs.is_empty());
        // Complete frame arrives.
        data.extend_from_slice(&h3_frame(FRAME_DATA, b"world"));
        let outs = process_stream(&mut conn, &mut st, 0, &data);
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0].frame_type, FRAME_DATA);
        assert_eq!(outs[0].frame_length, 5);
        assert_eq!(outs[1].frame_length, 5);
        // Re-feeding the same buffer does not re-emit.
        assert!(process_stream(&mut conn, &mut st, 0, &data).is_empty());
    }

    #[test]
    fn malformed_inputs_do_not_panic() {
        let mut conn = ConnH3::default();
        // Bidirectional stream with garbage.
        let mut st = StreamH3::default();
        let _ = process_stream(&mut conn, &mut st, 0, &[0xff, 0xff, 0xff, 0xff, 0x01]);
        // Unidirectional QPACK encoder stream with truncated instruction.
        let mut st = StreamH3::default();
        let _ = process_stream(&mut conn, &mut st, 2, &[0x02, 0xc0, 0x1f]);
        // Truncated stream type varint.
        let mut st = StreamH3::default();
        let _ = process_stream(&mut conn, &mut st, 3, &[0x40]);
    }
}
