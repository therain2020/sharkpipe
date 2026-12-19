//! gRPC over HTTP/2 stream dissection.
//!
//! gRPC is detected from HTTP/2 streams whose request HEADERS carry
//! `content-type: application/grpc` (or `application/grpc+proto` etc.) with
//! `:method POST` / a `/pkg.Service/Method` path, or whose response HEADERS
//! carry a gRPC content-type. DATA payloads per stream/direction are framed as
//! a 5-byte prefix (1-byte compressed flag + 4-byte big-endian message length)
//! followed by the message; multiple messages may concatenate on a stream.
//! Complete messages are decoded schema-lessly with [`super::protobuf`].
//! When a direction's headers declare `grpc-encoding: gzip`, messages with
//! `compressed_flag == 1` are gunzipped (RFC 1952) before protobuf decoding;
//! the encoding is reported as `grpc.encoding` (`gzip` / `identity`).

use crate::dissect::http2::{collect_streams, H2StreamView};
use crate::dissect::protobuf;
use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};
use std::collections::BTreeSet;

const PROTOCOL: &str = "grpc";
const LAYER_NAME: &str = "gRPC";

/// Max characters of the protobuf summary attached to `grpc.message`.
const MAX_MESSAGE_DISPLAY: usize = 512;
/// Max flattened protobuf field entries emitted per gRPC message.
const MAX_PROTO_FIELDS: usize = 256;
/// Sanity cap on a single gRPC message length (longer prefixes are ignored;
/// likely frames out of sync).
const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;

/// Dissect gRPC messages carried over an HTTP/2 connection.
///
/// Emits one `grpc` layer event per complete gRPC message at the frame where
/// the message completes. Non-gRPC HTTP/2 streams produce no events.
pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    let c_streams = collect_streams(c2s);
    let s_streams = collect_streams(s2c);

    let mut ids: BTreeSet<u32> = BTreeSet::new();
    for s in &c_streams {
        ids.insert(s.streamid);
    }
    for s in &s_streams {
        ids.insert(s.streamid);
    }

    for id in ids {
        let cs = c_streams.iter().find(|s| s.streamid == id);
        let ss = s_streams.iter().find(|s| s.streamid == id);
        let is_grpc = cs.map(|s| is_grpc_request(&s.headers)).unwrap_or(false)
            || ss.map(|s| is_grpc_response(&s.headers)).unwrap_or(false);
        if !is_grpc {
            continue;
        }
        if let Some(cs) = cs {
            let enc = resolve_encoding(&cs.headers);
            dissect_direction_data(c2s, cs, &enc, out);
        }
        if let Some(ss) = ss {
            let enc = resolve_encoding(&ss.headers);
            dissect_direction_data(s2c, ss, &enc, out);
        }
    }
}

/// Per-direction message encoding from the `grpc-encoding` header (gRPC allow a
/// comma-separated list; the first entry is the one used). Absent header means
/// `identity`.
fn resolve_encoding(headers: &[(String, String)]) -> String {
    match header_value(headers, "grpc-encoding") {
        Some(v) => {
            let first = v.split(',').next().unwrap_or("").trim().to_ascii_lowercase();
            if first.is_empty() {
                "identity".to_string()
            } else {
                first
            }
        }
        None => "identity".to_string(),
    }
}

/// Decode a protobuf body and emit `grpc.message` + flat `grpc.proto_*` fields.
fn emit_protobuf(ev: &mut StreamEvent, body: &[u8]) {
    let fields = protobuf::decode_message(body);
    let mut summary = protobuf::format_message(&fields, 0);
    if summary.chars().count() > MAX_MESSAGE_DISPLAY {
        summary = summary.chars().take(MAX_MESSAGE_DISPLAY - 3).collect::<String>() + "...";
    }
    ev.field(
        "grpc.message",
        "Message",
        FieldValue::Str(summary.clone()),
        summary,
    );
    let flat = protobuf::flatten_fields(&fields, 0, MAX_PROTO_FIELDS);
    for (number, wire_type, value) in &flat {
        ev.field(
            "grpc.proto_field_number",
            "Field Number",
            FieldValue::U64(*number),
            number.to_string(),
        );
        ev.field(
            "grpc.proto_wire_type",
            "Wire Type",
            FieldValue::U64(*wire_type),
            format!("{} ({})", protobuf::wire_type_name(*wire_type), wire_type),
        );
        ev.field(
            "grpc.proto_value",
            "Value",
            FieldValue::Str(value.clone()),
            value.clone(),
        );
    }
    ev.set_info(format!("gRPC message, {} fields", fields.len()));
}

/// Split one direction's DATA payloads for a stream into gRPC messages and emit
/// events at each message's completing frame.
fn dissect_direction_data(
    stream: &ByteStream,
    view: &H2StreamView,
    encoding: &str,
    out: &mut Vec<StreamEvent>,
) {
    if view.data.is_empty() {
        return;
    }
    // Concatenate the stream's DATA payload slices and remember, for each
    // assembled byte, its offset in the direction's ByteStream (to attribute
    // the message to its completing frame).
    let mut buf: Vec<u8> = Vec::new();
    let mut origins: Vec<usize> = Vec::new();
    for &(s, e) in &view.data {
        if e <= s || e > stream.bytes.len() {
            continue;
        }
        buf.extend_from_slice(&stream.bytes[s..e]);
        origins.extend(s..e);
    }

    let mut pos = 0usize;
    while pos + 5 <= buf.len() {
        let compressed = buf[pos];
        let len = u32::from_be_bytes([
            buf[pos + 1],
            buf[pos + 2],
            buf[pos + 3],
            buf[pos + 4],
        ]) as usize;
        if compressed > 1 {
            let frame = stream.frame_at(origins[pos]).unwrap_or(0);
            let mut ev = StreamEvent::new(frame, PROTOCOL, LAYER_NAME);
            let msg = format!("gRPC invalid compressed flag {}", compressed);
            ev.expert(Severity::Note, "Malformed", &msg);
            ev.set_info("gRPC invalid message framing");
            out.push(ev);
            return;
        }
        let msg_start = pos + 5;
        if len > MAX_MESSAGE_LEN || len > buf.len() - msg_start {
            // Incomplete message: wait for more DATA (nothing emitted).
            break;
        }
        let msg_end = msg_start + len;
        let end_origin = origins[msg_end - 1];
        let frame = stream.frame_at(end_origin).unwrap_or(0);

        let msg = &buf[msg_start..msg_end];
        let mut ev = StreamEvent::new(frame, PROTOCOL, LAYER_NAME);
        ev.field(
            "grpc.compressed_flag",
            "Compressed Flag",
            FieldValue::U64(compressed as u64),
            compressed.to_string(),
        );
        ev.field(
            "grpc.encoding",
            "Message Encoding",
            FieldValue::Str(encoding.to_string()),
            encoding.to_string(),
        );
        ev.field(
            "grpc.message_length",
            "Message Length",
            FieldValue::U64(len as u64),
            len.to_string(),
        );
        if compressed == 0 {
            emit_protobuf(&mut ev, msg);
        } else if encoding == "gzip" {
            match crate::inflate::gzip_decompress(msg) {
                Ok(plain) => emit_protobuf(&mut ev, &plain),
                Err(err) => {
                    let note = format!("gRPC gzip decompression failed: {}", err);
                    ev.expert(Severity::Note, "Malformed", &note);
                    ev.set_info(format!("gRPC message, {} bytes (compressed, decode failed)", len));
                }
            }
        } else {
            ev.expert(
                Severity::Note,
                "Protocol",
                "gRPC compressed message (flag=1); payload not decoded",
            );
            ev.set_info(format!("gRPC message, {} bytes (compressed)", len));
        }
        out.push(ev);
        pos = msg_end;
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn is_grpc_content_type(ct: Option<&str>) -> bool {
    match ct {
        Some(v) => {
            let v = v.trim().to_ascii_lowercase();
            v.starts_with("application/grpc")
        }
        None => false,
    }
}

/// Does `path` look like a gRPC `/{package.Service}/{Method}` path?
fn looks_like_grpc_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let mut it = rest.split('/');
    let service = it.next().unwrap_or("");
    let method = it.next().unwrap_or("");
    if it.next().is_some() {
        return false;
    }
    !service.is_empty()
        && !method.is_empty()
        && service.contains('.')
        && !service.chars().any(|c| c.is_whitespace())
        && !method.chars().any(|c| c.is_whitespace())
}

/// Client-side (request) HEADERS: `content-type` starts with `application/grpc`
/// and either `:method` is POST (or absent) or the path looks gRPC-shaped.
fn is_grpc_request(headers: &[(String, String)]) -> bool {
    let ct = header_value(headers, "content-type");
    if !is_grpc_content_type(ct) {
        return false;
    }
    let method = header_value(headers, ":method");
    let path = header_value(headers, ":path");
    let post = method.map(|m| m.eq_ignore_ascii_case("POST")).unwrap_or(false);
    post || method.is_none() || path.map(looks_like_grpc_path).unwrap_or(false)
}

/// Server-side HEADERS: an HTTP/2 response (`:status` present) whose
/// `content-type` starts with `application/grpc`.
fn is_grpc_response(headers: &[(String, String)]) -> bool {
    if header_value(headers, ":status").is_none() {
        return false;
    }
    is_grpc_content_type(header_value(headers, "content-type"))
}
