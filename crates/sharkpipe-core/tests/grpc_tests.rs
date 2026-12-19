//! gRPC over HTTP/2 + schema-less protobuf tests for M19.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::dissect::protobuf::{self, ProtoField, ProtoValue};
use sharkpipe_core::types::{FieldValue, Packet, RawFrame, Severity};
use sharkpipe_core::Capture;

// ---------------------------------------------------------------------------
// Protobuf wire-format vectors
// ---------------------------------------------------------------------------

fn hex(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(clean.len() % 2 == 0, "odd hex length");
    clean
        .chunks(2)
        .map(|c| {
            let hi = (c[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (c[1] as char).to_digit(16).expect("hex") as u8;
            (hi << 4) | lo
        })
        .collect()
}

#[test]
fn protobuf_varint_string_nested_and_fixed_vectors() {
    // field 1 = 150 (varint): 08 96 01
    let f = protobuf::decode_message(&hex("08 96 01"));
    assert_eq!(
        f,
        vec![ProtoField {
            number: 1,
            wire_type: 0,
            value: ProtoValue::Varint(150),
        }]
    );
    assert_eq!(protobuf::format_message(&f, 0), "1: 150");

    // field 2 = "testing" (length-delimited): 12 07 "testing"
    let f = protobuf::decode_message(&hex("12 07 7465 7374 696e 67"));
    assert_eq!(
        f,
        vec![ProtoField {
            number: 2,
            wire_type: 2,
            value: ProtoValue::Bytes(b"testing".to_vec()),
        }]
    );
    assert_eq!(protobuf::format_message(&f, 0), "2: \"testing\"");

    // nested message: field 3 { field 1 = 150 }: 1a 03 08 96 01
    let f = protobuf::decode_message(&hex("1a 03 08 96 01"));
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].number, 3);
    assert_eq!(f[0].wire_type, 2);
    assert_eq!(f[0].value, ProtoValue::Bytes(hex("08 96 01")));
    assert_eq!(protobuf::format_value(&f[0].value, 0), "{1: 150}");
    assert_eq!(protobuf::format_message(&f, 0), "3: {1: 150}");
    let flat = protobuf::flatten_fields(&f, 0, 256);
    assert_eq!(
        flat,
        vec![
            (3u64, 2u64, "{1: 150}".to_string()),
            (1, 0, "150".to_string()),
        ]
    );

    // fixed64: field 4 (wire type 1) = 0x0102030405060708 (LE bytes)
    let f = protobuf::decode_message(&hex("21 08 07 06 05 04 03 02 01"));
    assert_eq!(
        f,
        vec![ProtoField {
            number: 4,
            wire_type: 1,
            value: ProtoValue::Fixed64(0x0102030405060708),
        }]
    );

    // fixed32: field 5 (wire type 5) = 0x12345678
    let f = protobuf::decode_message(&hex("2d 78 56 34 12"));
    assert_eq!(
        f,
        vec![ProtoField {
            number: 5,
            wire_type: 5,
            value: ProtoValue::Fixed32(0x12345678),
        }]
    );

    // non-printable bytes render as hex
    let f = protobuf::decode_message(&hex("32 02 fffe"));
    assert_eq!(protobuf::format_message(&f, 0), "6: 0xfffe");

    // quotes inside strings are escaped
    let f = protobuf::decode_message(&hex("12 03 61 22 62")); // field 2 = a"b
    assert_eq!(protobuf::format_message(&f, 0), "2: \"a\\\"b\"");

    // empty length-delimited payload renders as an empty string
    let f = protobuf::decode_message(&hex("12 00"));
    assert_eq!(protobuf::format_message(&f, 0), "2: \"\"");

    // multi-digit varint (field 1 = u64::MAX-ish)
    let f = protobuf::decode_message(&hex("08 ff ff ff ff ff ff ff ff ff 01"));
    assert_eq!(f[0].value, ProtoValue::Varint(u64::MAX));

    // wire type names
    assert_eq!(protobuf::wire_type_name(0), "varint");
    assert_eq!(protobuf::wire_type_name(1), "64-bit");
    assert_eq!(protobuf::wire_type_name(2), "length-delimited");
    assert_eq!(protobuf::wire_type_name(5), "32-bit");
}

#[test]
fn protobuf_malformed_truncated_and_limits_no_panic() {
    // truncated varint
    assert!(protobuf::decode_message(&hex("08 96")).is_empty());
    // truncated string payload: the earlier complete field survives
    let f = protobuf::decode_message(&hex("08 96 01 12 07 7465"));
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].value, ProtoValue::Varint(150));
    // field length exceeding the buffer
    assert!(protobuf::decode_message(&hex("12 7f 61 62")).is_empty());
    // groups (wire type 3/4) are rejected gracefully
    assert!(protobuf::decode_message(&hex("0b")).is_empty());
    assert!(protobuf::decode_message(&hex("0c")).is_empty());
    // reserved wire types 6/7
    assert!(protobuf::decode_message(&hex("0e")).is_empty());
    assert!(protobuf::decode_message(&hex("0f")).is_empty());
    // field number 0
    assert!(protobuf::decode_message(&hex("00 01")).is_empty());
    // overlong varint (>10 bytes)
    let mut over = vec![0x08u8];
    over.extend_from_slice(&[0xff; 11]);
    assert!(protobuf::decode_message(&over).is_empty());
    // truncated fixed64 / fixed32
    assert!(protobuf::decode_message(&hex("21 01 02 03")).is_empty());
    assert!(protobuf::decode_message(&hex("2d 01 02")).is_empty());
    // empty input
    assert!(protobuf::decode_message(&[]).is_empty());

    // every single byte and random-ish noise: never panic
    for b in 0..=255u8 {
        let _ = protobuf::decode_message(&[b]);
        let _ = protobuf::format_message(&protobuf::decode_message(&[b]), 0);
    }
    let noise: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
    let _ = protobuf::format_message(&protobuf::decode_message(&noise), 0);

    // field cap: 300 fields of 08 01 -> capped at MAX_FIELDS
    let mut many = Vec::new();
    for _ in 0..300 {
        many.extend_from_slice(&[0x08, 0x01]);
    }
    let f = protobuf::decode_message(&many);
    assert_eq!(f.len(), protobuf::MAX_FIELDS);

    // decode_nested respects the depth budget
    assert!(protobuf::decode_nested(&hex("08 96 01"), 4).is_empty());
    assert_eq!(protobuf::decode_nested(&hex("08 96 01"), 0).len(), 1);

    // nested depth limit: 4 levels of wrapping; only 3 levels expand
    let inner = hex("08 96 01");
    let mut msg = inner;
    for _ in 0..4 {
        let mut next = vec![0x1a, msg.len() as u8];
        next.extend_from_slice(&msg);
        msg = next;
    }
    let f = protobuf::decode_message(&msg);
    let s = protobuf::format_message(&f, 0);
    assert_eq!(s.matches('{').count(), 3, "summary = {}", s);
    assert!(s.contains("0x089601"), "summary = {}", s);
    let flat = protobuf::flatten_fields(&f, 0, 256);
    assert_eq!(flat.len(), 4);
}

// ---------------------------------------------------------------------------
// End-to-end capture helpers (eth/ipv4/tcp, same layout as stream_app_tests)
// ---------------------------------------------------------------------------

const SYN: u8 = 0x02;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];
const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

fn raw(number: u32, data: Vec<u8>) -> RawFrame {
    let len = data.len() as u32;
    RawFrame {
        number,
        ts_sec: 1_700_000_000 + number as i64,
        ts_nsec: 0,
        captured_len: len,
        original_len: len,
        link_type: 1,
        interface_id: 0,
        data,
    }
}

fn checksum_v4(src: [u8; 4], dst: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let mut buf = Vec::new();
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.push(0);
    buf.push(proto);
    buf.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    buf.extend_from_slice(segment);
    internet_checksum(&buf)
}

#[allow(clippy::too_many_arguments)]
fn tcp_v4(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut seg = Vec::new();
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack.to_be_bytes());
    seg.push(0x50);
    seg.push(flags);
    seg.extend_from_slice(&64240u16.to_be_bytes());
    seg.extend_from_slice(&[0, 0]);
    seg.extend_from_slice(&[0, 0]);
    seg.extend_from_slice(payload);
    let ck = checksum_v4(src, dst, 6, &seg);
    seg[16..18].copy_from_slice(&ck.to_be_bytes());
    seg
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut v = vec![0u8; 20];
    v[0] = 0x45;
    v[2..4].copy_from_slice(&total_len.to_be_bytes());
    v[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    v[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    v[8] = 64;
    v[9] = proto;
    v[12..16].copy_from_slice(&src);
    v[16..20].copy_from_slice(&dst);
    let ck = internet_checksum(&v);
    v[10..12].copy_from_slice(&ck.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

#[allow(clippy::too_many_arguments)]
fn eth_ipv4(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    sip: [u8; 4],
    dip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let seg = tcp_v4(sip, dip, sport, dport, seq, ack, flags, payload);
    let ip = ipv4(sip, dip, 6, &seg);
    let mut v = Vec::new();
    v.extend_from_slice(&dst_mac);
    v.extend_from_slice(&src_mac);
    v.extend_from_slice(&0x0800u16.to_be_bytes());
    v.extend_from_slice(&ip);
    v
}

struct Conn {
    cport: u16,
    sport: u16,
    cseq: u32,
    sseq: u32,
    frames: Vec<RawFrame>,
}

impl Conn {
    fn new(cport: u16, sport: u16) -> Self {
        let mut c = Conn {
            cport,
            sport,
            cseq: 1001,
            sseq: 5001,
            frames: Vec::new(),
        };
        c.push(false, 1000, 0, SYN, &[]);
        c.push(true, 5000, 1001, SYN | ACK, &[]);
        c
    }

    fn push(&mut self, from_server: bool, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
        let n = self.frames.len() as u32 + 1;
        let data = if from_server {
            eth_ipv4(
                SERVER_MAC,
                CLIENT_MAC,
                SERVER_IP,
                CLIENT_IP,
                self.sport,
                self.cport,
                seq,
                ack,
                flags,
                payload,
            )
        } else {
            eth_ipv4(
                CLIENT_MAC,
                SERVER_MAC,
                CLIENT_IP,
                SERVER_IP,
                self.cport,
                self.sport,
                seq,
                ack,
                flags,
                payload,
            )
        };
        self.frames.push(raw(n, data));
    }

    fn c2s(&mut self, payload: &[u8]) {
        let seq = self.cseq;
        self.cseq += payload.len() as u32;
        let ack = self.sseq;
        self.push(false, seq, ack, PSH | ACK, payload);
    }

    fn s2c(&mut self, payload: &[u8]) {
        let seq = self.sseq;
        self.sseq += payload.len() as u32;
        let ack = self.cseq;
        self.push(true, seq, ack, PSH | ACK, payload);
    }

    fn capture(self) -> Capture {
        let cap = Capture::from_raw("test".into(), self.frames);
        assert!(
            cap.invariants.ok,
            "invariants failed: {:#?}",
            cap.invariants
                .checks
                .iter()
                .filter(|c| !c.ok)
                .collect::<Vec<_>>()
        );
        cap
    }
}

fn pkt(cap: &Capture, n: u32) -> &Packet {
    cap.frame(n).unwrap_or_else(|| panic!("frame {} missing", n))
}

fn u64_field(p: &Packet, name: &str) -> u64 {
    match p
        .field(name)
        .unwrap_or_else(|| panic!("frame {} missing field {}", p.meta.number, name))
        .value
    {
        FieldValue::U64(v) => v,
        ref other => panic!("field {} is not U64: {:?}", name, other),
    }
}

fn str_field(p: &Packet, name: &str) -> String {
    match p
        .field(name)
        .unwrap_or_else(|| panic!("frame {} missing field {}", p.meta.number, name))
        .value
    {
        FieldValue::Str(ref s) => s.clone(),
        ref other => panic!("field {} is not Str: {:?}", name, other),
    }
}

fn all_u64(p: &Packet, name: &str) -> Vec<u64> {
    p.fields(name)
        .map(|f| match f.value {
            FieldValue::U64(v) => v,
            ref other => panic!("field {} is not U64: {:?}", name, other),
        })
        .collect()
}

fn all_str(p: &Packet, name: &str) -> Vec<String> {
    p.fields(name)
        .map(|f| f.value.as_str().unwrap_or("").to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// HTTP/2 + HPACK builders
// ---------------------------------------------------------------------------

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn frame(ftype: u8, flags: u8, streamid: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    assert!(len <= 0xff_ffff);
    let mut v = vec![
        (len >> 16) as u8,
        (len >> 8) as u8,
        len as u8,
        ftype,
        flags,
        ((streamid >> 24) & 0x7f) as u8,
        (streamid >> 16) as u8,
        (streamid >> 8) as u8,
        streamid as u8,
    ];
    v.extend_from_slice(payload);
    v
}

/// HPACK: Literal Header Field without Indexing — New Name (0x00), len-prefixed
/// name and value strings (no Huffman). Keeps the dynamic table untouched.
fn hpack_literal(name: &str, value: &str) -> Vec<u8> {
    let mut v = vec![0x00];
    v.push(name.len() as u8);
    v.extend_from_slice(name.as_bytes());
    v.push(value.len() as u8);
    v.extend_from_slice(value.as_bytes());
    v
}

fn grpc_request_headers(path: &str, content_type: &str) -> Vec<u8> {
    grpc_request_headers_with(path, content_type, &[])
}

/// Same as `grpc_request_headers` plus arbitrary extra literal headers
/// (e.g. `grpc-encoding`).
fn grpc_request_headers_with(
    path: &str,
    content_type: &str,
    extra: &[(&str, &str)],
) -> Vec<u8> {
    let mut block = vec![0x83]; // indexed static 3 = :method POST
    block.extend(hpack_literal(":scheme", "http"));
    block.extend(hpack_literal(":path", path));
    block.extend(hpack_literal("content-type", content_type));
    for (name, value) in extra {
        block.extend(hpack_literal(name, value));
    }
    frame(0x1, 0x4, 1, &block)
}

/// 5-byte gRPC prefix + body.
fn grpc_message(compressed: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![compressed];
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}

/// Protobuf: field 1 = 150, field 2 = "testing" (12 bytes).
fn sample_proto_body() -> Vec<u8> {
    hex("08 96 01 12 07 7465 7374 696e 67")
}

const GRPC_CT: &str = "application/grpc";
const GRPC_PATH: &str = "/example.Echo/Say";

// ---------------------------------------------------------------------------
// End-to-end gRPC tests
// ---------------------------------------------------------------------------

fn unary_frames() -> Vec<RawFrame> {
    let mut c = Conn::new(50123, 8080);
    c.c2s(PREFACE); // frame 3: client connection preface
    c.c2s(&frame(0x4, 0x0, 0, &[])); // frame 4: SETTINGS
    c.c2s(&grpc_request_headers(GRPC_PATH, GRPC_CT)); // frame 5: HEADERS
    let msg = grpc_message(0, &sample_proto_body());
    c.c2s(&frame(0x0, 0x0, 1, &msg)); // frame 6: DATA

    let mut resp_headers = vec![0x88]; // indexed static 8 = :status 200
    resp_headers.extend(hpack_literal("content-type", GRPC_CT));
    c.s2c(&frame(0x1, 0x4, 1, &resp_headers)); // frame 7: response HEADERS
    let resp_body = hex("18 07"); // field 3 = 7
    let resp_msg = grpc_message(0, &resp_body);
    c.s2c(&frame(0x0, 0x1, 1, &resp_msg)); // frame 8: response DATA
    c.frames
}

#[test]
fn grpc_unary_request_and_response() {
    let cap = Capture::from_raw("test".into(), unary_frames());
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);

    // Prefaces/SETTINGS/HEADERS frames carry no grpc layer.
    for n in [1, 2, 3, 4, 5] {
        let p = pkt(&cap, n);
        assert!(!p.has_protocol("grpc"), "frame {} unexpectedly grpc", n);
        assert!(p.fields("grpc.message").next().is_none());
    }

    // Frame 6: request DATA completes the gRPC message.
    let f6 = pkt(&cap, 6);
    assert!(f6.has_protocol("grpc"));
    let layer = f6.layer("grpc").unwrap();
    assert_eq!(layer.name, "gRPC");
    assert_eq!(u64_field(f6, "grpc.compressed_flag"), 0);
    assert_eq!(u64_field(f6, "grpc.message_length"), 12);
    assert_eq!(str_field(f6, "grpc.message"), "1: 150, 2: \"testing\"");
    assert_eq!(all_u64(f6, "grpc.proto_field_number"), vec![1, 2]);
    assert_eq!(all_u64(f6, "grpc.proto_wire_type"), vec![0, 2]);
    assert_eq!(
        all_str(f6, "grpc.proto_value"),
        vec!["150".to_string(), "\"testing\"".to_string()]
    );
    assert_eq!(f6.info, "gRPC message, 2 fields");
    assert_eq!(f6.top_protocol, "grpc");
    let protocols = str_field(f6, "frame.protocols");
    assert!(protocols.contains("http2"), "protocols = {}", protocols);
    assert!(protocols.contains("grpc"), "protocols = {}", protocols);
    assert!(f6.has_protocol("http2"));

    // Frame 7: response HEADERS only, no gRPC message yet.
    let f7 = pkt(&cap, 7);
    assert!(!f7.has_protocol("grpc"));
    assert_eq!(
        f7.field("http2.headers.status").map(|f| f.display.clone()),
        Some("200".to_string())
    );

    // Frame 8: response DATA completes the response message.
    let f8 = pkt(&cap, 8);
    assert!(f8.has_protocol("grpc"));
    assert_eq!(u64_field(f8, "grpc.compressed_flag"), 0);
    assert_eq!(u64_field(f8, "grpc.message_length"), 2);
    assert_eq!(str_field(f8, "grpc.message"), "3: 7");
    assert_eq!(all_u64(f8, "grpc.proto_field_number"), vec![3]);
    assert_eq!(all_u64(f8, "grpc.proto_wire_type"), vec![0]);
    assert_eq!(all_str(f8, "grpc.proto_value"), vec!["7".to_string()]);
    assert_eq!(f8.info, "gRPC message, 1 fields");
    assert_eq!(f8.top_protocol, "grpc");
}

#[test]
fn grpc_deterministic_output() {
    let a = Capture::from_raw("test".into(), unary_frames());
    let b = Capture::from_raw("test".into(), unary_frames());
    assert_eq!(format!("{:?}", a.frames), format!("{:?}", b.frames));
}

#[test]
fn grpc_multiple_concatenated_messages_same_data_frame() {
    let mut c = Conn::new(50124, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, GRPC_CT));
    // Two messages concatenated in one DATA frame.
    let mut data = grpc_message(0, &sample_proto_body());
    data.extend(grpc_message(0, &hex("18 07")));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &data));
    c.c2s(&client);
    let cap = c.capture();

    // Frames: 1 SYN, 2 SYN-ACK, 3 all client bytes (preface+headers+data).
    let f3 = pkt(&cap, 3);
    let grpc_layers: Vec<_> = f3
        .layers
        .iter()
        .filter(|l| l.protocol == "grpc")
        .collect();
    assert_eq!(grpc_layers.len(), 2, "expected two gRPC messages in one frame");
    assert_eq!(all_u64(f3, "grpc.compressed_flag"), vec![0, 0]);
    assert_eq!(all_u64(f3, "grpc.message_length"), vec![12, 2]);
    assert_eq!(
        all_str(f3, "grpc.message"),
        vec![
            "1: 150, 2: \"testing\"".to_string(),
            "3: 7".to_string()
        ]
    );
    assert_eq!(all_u64(f3, "grpc.proto_field_number"), vec![1, 2, 3]);
    assert_eq!(all_u64(f3, "grpc.proto_wire_type"), vec![0, 2, 0]);
}

#[test]
fn grpc_message_split_across_data_frames() {
    let msg = grpc_message(0, &sample_proto_body()); // 17 bytes
    let mut c = Conn::new(50125, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, GRPC_CT));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &msg[..8])); // partial
    c.c2s(&client);
    let cap = c.capture();
    // Partial message: nothing emitted yet.
    assert!(!pkt(&cap, 3).has_protocol("grpc"));

    // Second DATA frame completes it; event must land on that frame.
    let mut rest: Vec<u8> = Vec::new();
    rest.extend_from_slice(&frame(0x0, 0x0, 1, &msg[8..]));
    // Use a fresh connection to keep frame numbering predictable.
    let mut c = Conn::new(50126, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, GRPC_CT));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &msg[..8]));
    c.c2s(&client); // frame 3
    c.c2s(&rest); // frame 4
    let cap2 = c.capture();
    assert!(!pkt(&cap2, 3).has_protocol("grpc"));
    let f4 = pkt(&cap2, 4);
    assert!(f4.has_protocol("grpc"));
    assert_eq!(u64_field(f4, "grpc.message_length"), 12);
    assert_eq!(str_field(f4, "grpc.message"), "1: 150, 2: \"testing\"");
    assert_eq!(all_u64(f4, "grpc.proto_field_number"), vec![1, 2]);
}

#[test]
fn grpc_truncated_message_emits_nothing() {
    let msg = grpc_message(0, &sample_proto_body()); // 17 bytes
    let mut c = Conn::new(50127, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, GRPC_CT));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &msg[..10])); // prefix + 5 of 12 body bytes
    c.c2s(&client);
    let cap = c.capture();
    for p in &cap.frames {
        assert!(!p.has_protocol("grpc"), "frame {} unexpectedly grpc", p.meta.number);
    }
    // The HTTP/2 DATA frame itself is still dissected.
    assert!(pkt(&cap, 3).has_protocol("http2"));
}

#[test]
fn grpc_compressed_flag() {
    let mut c = Conn::new(50128, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, "application/grpc+proto"));
    let msg = grpc_message(1, &[0xfa, 0xfb, 0xfc, 0xfd, 0xfe]);
    client.extend_from_slice(&frame(0x0, 0x0, 1, &msg));
    c.c2s(&client);
    let cap = c.capture();
    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("grpc"));
    assert_eq!(u64_field(f3, "grpc.compressed_flag"), 1);
    assert_eq!(u64_field(f3, "grpc.message_length"), 5);
    assert!(f3.fields("grpc.message").next().is_none());
    assert!(f3.fields("grpc.proto_field_number").next().is_none());
    let layer = f3.layer("grpc").unwrap();
    assert!(layer
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("compressed")));
    assert_eq!(f3.info, "gRPC message, 5 bytes (compressed)");
}

fn plain_http2_frames(method: u8, path: &str, ct: &str, data: &[u8]) -> Vec<RawFrame> {
    let mut c = Conn::new(50129, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    let mut block = vec![0x80 | method];
    block.extend(hpack_literal(":scheme", "http"));
    block.extend(hpack_literal(":path", path));
    block.extend(hpack_literal("content-type", ct));
    client.extend_from_slice(&frame(0x1, 0x4, 1, &block));
    client.extend_from_slice(&frame(0x0, 0x1, 1, data));
    c.c2s(&client);
    c.frames
}

#[test]
fn plain_http2_emits_no_grpc_layers() {
    // GET text/plain
    let cap = Capture::from_raw(
        "test".into(),
        plain_http2_frames(2, "/", "text/plain", b"hello"),
    );
    assert!(cap.invariants.ok);
    for p in &cap.frames {
        assert!(!p.has_protocol("grpc"), "frame {} unexpectedly grpc", p.meta.number);
        assert!(p.fields("grpc.message").next().is_none());
        assert!(p.fields("grpc.proto_field_number").next().is_none());
    }
    assert!(pkt(&cap, 3).has_protocol("http2"));

    // POST application/json whose DATA happens to look like protobuf bytes.
    let cap = Capture::from_raw(
        "test".into(),
        plain_http2_frames(3, "/api/v1/items", "application/json", &sample_proto_body()),
    );
    assert!(cap.invariants.ok);
    for p in &cap.frames {
        assert!(!p.has_protocol("grpc"));
    }
}

#[test]
fn grpc_requires_post_or_grpc_path() {
    // GET with content-type application/grpc is not a gRPC request and the
    // server response has no grpc content-type either -> no grpc layer.
    let cap = Capture::from_raw(
        "test".into(),
        plain_http2_frames(2, "/", GRPC_CT, &grpc_message(0, &sample_proto_body())),
    );
    for p in &cap.frames {
        assert!(!p.has_protocol("grpc"), "frame {} unexpectedly grpc", p.meta.number);
    }
}

#[test]
fn grpc_all_wire_types_and_nested_message() {
    // body: field3 {field1=150}, field4 fixed64, field5 fixed32, field6 bytes(ff fe)
    let body = hex("1a 03 08 96 01 21 08 07 06 05 04 03 02 01 2d 78 56 34 12 32 02 ff fe");
    assert_eq!(body.len(), 23);
    let mut c = Conn::new(50130, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, GRPC_CT));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &grpc_message(0, &body)));
    c.c2s(&client);
    let cap = c.capture();

    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("grpc"));
    assert_eq!(u64_field(f3, "grpc.message_length"), 23);
    assert_eq!(
        str_field(f3, "grpc.message"),
        "3: {1: 150}, 4: 72623859790382856, 5: 305419896, 6: 0xfffe"
    );
    assert_eq!(all_u64(f3, "grpc.proto_field_number"), vec![3, 1, 4, 5, 6]);
    assert_eq!(all_u64(f3, "grpc.proto_wire_type"), vec![2, 0, 1, 5, 2]);
    assert_eq!(
        all_str(f3, "grpc.proto_value"),
        vec![
            "{1: 150}".to_string(),
            "150".to_string(),
            "72623859790382856".to_string(),
            "305419896".to_string(),
            "0xfffe".to_string(),
        ]
    );
    assert_eq!(f3.info, "gRPC message, 4 fields");
}

#[test]
fn grpc_invalid_framing_and_odd_inputs_no_panic() {
    // Invalid compressed flag (2) emits a note instead of a message.
    let mut c = Conn::new(50131, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, GRPC_CT));
    let bad = grpc_message(2, &hex("08 96 01"));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &bad));
    c.c2s(&client);
    let cap = c.capture();
    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("grpc"));
    assert!(f3.fields("grpc.proto_field_number").next().is_none());
    let layer = f3.layer("grpc").unwrap();
    assert!(layer
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("invalid compressed flag")));

    // Prefix shorter than 5 bytes -> nothing emitted, no panic.
    let mut c = Conn::new(50132, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, GRPC_CT));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &[0x00, 0x00, 0x00]));
    c.c2s(&client);
    let cap = c.capture();
    for p in &cap.frames {
        assert!(!p.has_protocol("grpc"), "frame {} unexpectedly grpc", p.meta.number);
    }

    // Absurd message length prefix claiming 0xffffffff bytes -> incomplete, no panic.
    let mut c = Conn::new(50133, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, GRPC_CT));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &[0x00, 0xff, 0xff, 0xff, 0xff, 0x08]));
    c.c2s(&client);
    let cap = c.capture();
    for p in &cap.frames {
        assert!(!p.has_protocol("grpc"), "frame {} unexpectedly grpc", p.meta.number);
    }

    // Empty gRPC message (length 0) is still emitted.
    let mut c = Conn::new(50134, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, GRPC_CT));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &[0x00, 0x00, 0x00, 0x00, 0x00]));
    c.c2s(&client);
    let cap = c.capture();
    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("grpc"));
    assert_eq!(u64_field(f3, "grpc.message_length"), 0);
    assert_eq!(f3.info, "gRPC message, 0 fields");
}

#[test]
fn grpc_garbage_protobuf_body_no_panic() {
    // Valid gRPC framing, body is not valid protobuf (truncated field).
    let mut c = Conn::new(50135, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, GRPC_CT));
    let garbage = hex("ff ff ff ff ff ff ff ff ff ff ff ff");
    client.extend_from_slice(&frame(0x0, 0x0, 1, &grpc_message(0, &garbage)));
    c.c2s(&client);
    let cap = c.capture();
    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("grpc"));
    assert_eq!(u64_field(f3, "grpc.message_length"), 12);
}

#[test]
fn grpc_detected_without_request_headers_via_response_content_type() {
    // Client HEADERS are unreadable/absent; the server response carries
    // content-type application/grpc, so the stream is still recognized.
    let mut c = Conn::new(50136, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    // A header block that fails HPACK decode (index out of range) -> no headers.
    client.extend_from_slice(&frame(0x1, 0x4, 1, &hex("82c1")));
    c.c2s(&client);
    let mut resp_headers = vec![0x88];
    resp_headers.extend(hpack_literal("content-type", GRPC_CT));
    c.s2c(&frame(0x1, 0x4, 1, &resp_headers)); // frame 4: response HEADERS
    c.s2c(&frame(0x0, 0x1, 1, &grpc_message(0, &hex("18 07")))); // frame 5: response DATA
    let cap = c.capture();
    let f5 = pkt(&cap, 5);
    assert!(f5.has_protocol("grpc"));
    assert_eq!(u64_field(f5, "grpc.message_length"), 2);
    assert_eq!(str_field(f5, "grpc.message"), "3: 7");
}

// ---------------------------------------------------------------------------
// gRPC gzip message encoding (M40)
// ---------------------------------------------------------------------------

// gzip (RFC 1952) of the 12-byte sample protobuf body
// `08 96 01 12 07 74 65 73 74 69 6e 67` (field 1 = 150, field 2 = "testing"),
// generated offline with Node's zlib.gzipSync.
const GZIP_SAMPLE_PROTO: &str = "1f8b080000000000000ae398c628c45e925a5c9299970e002e06d55e0c000000";
// gzip of the 2-byte response body `18 07` (field 3 = 7).
const GZIP_SAMPLE_RESP: &str = "1f8b080000000000000a93600700051fa65d02000000";

#[test]
fn grpc_gzip_request_message_is_decompressed_and_decoded() {
    let compressed = hex(GZIP_SAMPLE_PROTO);
    let mut c = Conn::new(50140, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers_with(
        GRPC_PATH,
        GRPC_CT,
        &[("grpc-encoding", "gzip")],
    ));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &grpc_message(1, &compressed)));
    c.c2s(&client);
    let cap = c.capture();

    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("grpc"));
    assert_eq!(u64_field(f3, "grpc.compressed_flag"), 1);
    assert_eq!(str_field(f3, "grpc.encoding"), "gzip");
    assert_eq!(u64_field(f3, "grpc.message_length"), compressed.len() as u64);
    assert_eq!(str_field(f3, "grpc.message"), "1: 150, 2: \"testing\"");
    assert_eq!(all_u64(f3, "grpc.proto_field_number"), vec![1, 2]);
    assert_eq!(all_u64(f3, "grpc.proto_wire_type"), vec![0, 2]);
    assert_eq!(
        all_str(f3, "grpc.proto_value"),
        vec!["150".to_string(), "\"testing\"".to_string()]
    );
    assert_eq!(f3.info, "gRPC message, 2 fields");
    let layer = f3.layer("grpc").unwrap();
    assert!(
        !layer.expert.iter().any(|e| e.message.contains("failed")),
        "unexpected expert note: {:?}",
        layer.expert
    );
}

#[test]
fn grpc_gzip_response_uses_response_direction_encoding() {
    let compressed = hex(GZIP_SAMPLE_RESP);
    let mut c = Conn::new(50141, 8080);
    // Request without grpc-encoding => identity; plain uncompressed message.
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers(GRPC_PATH, GRPC_CT));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &grpc_message(0, &sample_proto_body())));
    c.c2s(&client);

    // Response headers declare grpc-encoding: gzip.
    let mut resp_headers = vec![0x88]; // :status 200
    resp_headers.extend(hpack_literal("content-type", GRPC_CT));
    resp_headers.extend(hpack_literal("grpc-encoding", "gzip"));
    c.s2c(&frame(0x1, 0x4, 1, &resp_headers));
    c.s2c(&frame(0x0, 0x1, 1, &grpc_message(1, &compressed)));
    let cap = c.capture();

    let f3 = pkt(&cap, 3);
    assert_eq!(str_field(f3, "grpc.encoding"), "identity");
    assert_eq!(str_field(f3, "grpc.message"), "1: 150, 2: \"testing\"");

    let f5 = pkt(&cap, 5);
    assert!(f5.has_protocol("grpc"));
    assert_eq!(u64_field(f5, "grpc.compressed_flag"), 1);
    assert_eq!(str_field(f5, "grpc.encoding"), "gzip");
    assert_eq!(u64_field(f5, "grpc.message_length"), compressed.len() as u64);
    assert_eq!(str_field(f5, "grpc.message"), "3: 7");
    assert_eq!(all_u64(f5, "grpc.proto_field_number"), vec![3]);
    assert_eq!(all_u64(f5, "grpc.proto_wire_type"), vec![0]);
    assert_eq!(all_str(f5, "grpc.proto_value"), vec!["7".to_string()]);
    assert_eq!(f5.info, "gRPC message, 1 fields");
}

#[test]
fn grpc_gzip_header_is_case_insensitive_and_list_uses_first_entry() {
    let compressed = hex(GZIP_SAMPLE_PROTO);
    let mut c = Conn::new(50144, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers_with(
        GRPC_PATH,
        GRPC_CT,
        &[("Grpc-Encoding", " GZIP, identity")],
    ));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &grpc_message(1, &compressed)));
    c.c2s(&client);
    let cap = c.capture();
    let f3 = pkt(&cap, 3);
    assert_eq!(str_field(f3, "grpc.encoding"), "gzip");
    assert_eq!(str_field(f3, "grpc.message"), "1: 150, 2: \"testing\"");
}

#[test]
fn grpc_corrupt_gzip_emits_note_and_skips_protobuf_decode() {
    let mut bad = hex(GZIP_SAMPLE_PROTO);
    let n = bad.len();
    bad[n - 1] ^= 0xff; // corrupt ISIZE trailer
    let mut c = Conn::new(50142, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers_with(
        GRPC_PATH,
        GRPC_CT,
        &[("grpc-encoding", "gzip")],
    ));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &grpc_message(1, &bad)));
    c.c2s(&client);
    let cap = c.capture();
    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("grpc"));
    assert_eq!(u64_field(f3, "grpc.compressed_flag"), 1);
    assert_eq!(str_field(f3, "grpc.encoding"), "gzip");
    assert!(f3.fields("grpc.message").next().is_none());
    assert!(f3.fields("grpc.proto_field_number").next().is_none());
    let layer = f3.layer("grpc").unwrap();
    assert!(layer
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("decompression failed")));

    // Truncated gzip stream (header only) -> same graceful note path.
    let mut c = Conn::new(50145, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers_with(
        GRPC_PATH,
        GRPC_CT,
        &[("grpc-encoding", "gzip")],
    ));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &grpc_message(1, &[0x1f, 0x8b, 0x08])));
    c.c2s(&client);
    let cap2 = c.capture();
    let f3b = pkt(&cap2, 3);
    assert!(f3b.fields("grpc.message").next().is_none());
    assert!(f3b
        .layer("grpc")
        .unwrap()
        .expert
        .iter()
        .any(|e| e.message.contains("decompression failed")));

    // Unsupported encoding: flag=1 payload stays undecoded with the generic note.
    let mut c = Conn::new(50143, 8080);
    let mut client: Vec<u8> = Vec::new();
    client.extend_from_slice(PREFACE);
    client.extend_from_slice(&grpc_request_headers_with(
        GRPC_PATH,
        GRPC_CT,
        &[("grpc-encoding", "deflate")],
    ));
    client.extend_from_slice(&frame(0x0, 0x0, 1, &grpc_message(1, &[1, 2, 3, 4])));
    c.c2s(&client);
    let cap3 = c.capture();
    let f3c = pkt(&cap3, 3);
    assert_eq!(str_field(f3c, "grpc.encoding"), "deflate");
    assert!(f3c.fields("grpc.message").next().is_none());
    let layer = f3c.layer("grpc").unwrap();
    assert!(layer
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("compressed message")));
}
