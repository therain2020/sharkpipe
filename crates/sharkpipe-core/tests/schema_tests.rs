//! Tests for schema-driven protocol definitions (M22, `sharkpipe_core::schema`).
//!
//! End-to-end tests build synthetic eth/ipv4/udp (and tcp) frames and run the
//! full `Capture::from_raw_with_options` pipeline with `options.schemas` set.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::capture::{Capture, CaptureOptions};
use sharkpipe_core::filter::CompiledFilter;
use sharkpipe_core::schema::{annotate, parse_schema, ProtoSchema};
use sharkpipe_core::types::{FieldValue, Packet, RawFrame};

const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const SRC_IP: [u8; 4] = [10, 0, 0, 1];
const DST_IP: [u8; 4] = [10, 0, 0, 2];

const MAIN_JSON: &str = r#"{
  "name": "myproto",
  "label": "My Protocol",
  "match": {"ports": [9999], "proto": "udp", "magic": "0001"},
  "fields": [
    {"name": "myproto.type", "label": "Type", "offset": 0, "size": 2, "endian": "big", "type": "u16"},
    {"name": "myproto.le", "label": "LE", "offset": 2, "size": 2, "endian": "little", "type": "u16"},
    {"name": "myproto.flags", "label": "Flags", "offset": 4, "size": 1, "type": "u8", "mask": "0xf0"},
    {"name": "myproto.src_ip", "label": "Source IP", "offset": 5, "size": 4, "type": "ipv4"},
    {"name": "myproto.mac", "label": "MAC", "offset": 9, "size": 6, "type": "mac"},
    {"name": "myproto.name", "label": "Name", "offset": 15, "type": "pstring8"},
    {"name": "myproto.tag", "label": "Tag", "offset": 21, "size": 4, "type": "ascii"},
    {"name": "myproto.items", "label": "Items", "offset": 25, "size": 2, "type": "u16", "count": 3},
    {"name": "myproto.body", "label": "Body", "offset": 31, "type": "rest"},
    {"name": "myproto.tlv", "label": "TLV", "offset": 31, "type": "tlv",
     "tlv_type_size": 1, "tlv_len_size": 1, "tlv_value_type": "str",
     "tlv_type_map": {"1": "myproto.host", "2": "myproto.port"}}
  ]
}"#;

const T2_JSON: &str = r#"{
  "name": "t2",
  "label": "T2 Protocol",
  "match": {"ports": [9998], "proto": "udp"},
  "fields": [
    {"name": "t2.cstr", "offset": 0, "type": "cstring"},
    {"name": "t2.p16", "offset": 3, "type": "pstring16", "endian": "little"},
    {"name": "t2.hex", "offset": 8, "size": 2, "type": "hex"},
    {"name": "t2.raw", "offset": 10, "size": 2, "type": "bytes"},
    {"name": "t2.v6", "offset": 12, "size": 16, "type": "ipv6"},
    {"name": "t2.s32", "offset": 28, "size": 4, "endian": "little", "type": "i32"},
    {"name": "t2.tlv", "offset": 32, "type": "tlv",
     "tlv_type_size": 1, "tlv_len_size": 1, "tlv_value_type": "u16",
     "tlv_type_map": {"7": "t2.port"}}
  ]
}"#;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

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

fn eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&dst);
    v.extend_from_slice(&src);
    v.extend_from_slice(&ethertype.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let mut v = vec![0u8; 20];
    v[0] = 0x45;
    v[2..4].copy_from_slice(&total.to_be_bytes());
    v[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    v[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    v[8] = 64;
    v[9] = proto;
    v[12..16].copy_from_slice(&src);
    v[16..20].copy_from_slice(&dst);
    let ck = internet_checksum(&v);
    v[10..12].copy_from_slice(&ck.to_be_bytes());
    let mut out = v;
    out.extend_from_slice(payload);
    out
}

fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(payload);
    v
}

fn tcp(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&1000u32.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v.push(0x50);
    v.push(flags);
    v.extend_from_slice(&64240u16.to_be_bytes());
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(payload);
    v
}

fn eth_udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    eth(
        DST_MAC,
        SRC_MAC,
        0x0800,
        &ipv4(SRC_IP, DST_IP, 17, &udp(sport, dport, payload)),
    )
}

fn eth_tcp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    eth(
        DST_MAC,
        SRC_MAC,
        0x0800,
        &ipv4(SRC_IP, DST_IP, 6, &tcp(sport, dport, 0x18, payload)),
    )
}

fn payload_main() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&1u16.to_be_bytes()); // 0..2 type = 1
    p.extend_from_slice(&0x1234u16.to_le_bytes()); // 2..4 le
    p.push(0xAB); // 4 flags -> 0xA0
    p.extend_from_slice(&[10, 1, 2, 3]); // 5..9 ipv4
    p.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // 9..15 mac
    p.push(5); // 15 pstring8 len
    p.extend_from_slice(b"alice"); // 16..21
    p.extend_from_slice(b"TAG1"); // 21..25
    p.extend_from_slice(&100u16.to_be_bytes()); // 25..27
    p.extend_from_slice(&200u16.to_be_bytes()); // 27..29
    p.extend_from_slice(&300u16.to_be_bytes()); // 29..31
    p.extend_from_slice(&[1, 1, b'x']); // 31..34 tlv type 1 host "x"
    p.extend_from_slice(&[2, 4]); // 34..36 tlv type 2 len 4
    p.extend_from_slice(b"8080"); // 36..40
    p.extend_from_slice(&[99, 3, 1, 2, 3]); // 40..45 unmapped type 99
    assert_eq!(p.len(), 45);
    p
}

fn payload_t2() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(b"hi\0"); // 0..3 cstring
    p.extend_from_slice(&[3, 0]); // 3..5 pstring16 little len 3
    p.extend_from_slice(b"abc"); // 5..8
    p.extend_from_slice(&[0x1a, 0x2b]); // 8..10 hex
    p.extend_from_slice(&[0xde, 0xad]); // 10..12 bytes
    p.extend_from_slice(&[
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ]); // 12..28 ipv6 2001:db8::1
    p.extend_from_slice(&(-2i32).to_le_bytes()); // 28..32 i32 LE = -2
    p.extend_from_slice(&[7, 2, 0x1f, 0x90]); // 32..36 tlv type 7 u16 8080
    assert_eq!(p.len(), 36);
    p
}

fn options_with(schemas: Vec<ProtoSchema>) -> CaptureOptions {
    CaptureOptions {
        schemas,
        ..Default::default()
    }
}

fn schema_from(json: &str) -> ProtoSchema {
    let s = parse_schema(json).unwrap_or_else(|e| panic!("parse failed: {}", e));
    s.validate().unwrap_or_else(|e| panic!("validate failed: {}", e));
    s
}

fn capture(frame: Vec<u8>, schemas: Vec<ProtoSchema>) -> Capture {
    let opts = options_with(schemas);
    let cap = Capture::from_raw_with_options("schema-tests".to_string(), vec![raw(1, frame)], &opts);
    assert!(
        cap.invariants.ok,
        "invariants failed: {:#?}",
        cap.invariants.checks.iter().filter(|c| !c.ok).collect::<Vec<_>>()
    );
    cap
}

fn assert_untouched(pkt: &Packet) {
    assert!(
        pkt.layers.iter().any(|l| l.protocol == "data"),
        "expected data layer, got: {:?}",
        pkt.layers.iter().map(|l| &l.protocol).collect::<Vec<_>>()
    );
    assert_eq!(pkt.top_protocol, "data");
    let protos = pkt.display("frame.protocols").unwrap_or("");
    assert!(
        protos.ends_with(":data"),
        "frame.protocols should end with :data, got {}",
        protos
    );
}

fn f_u64(pkt: &Packet, name: &str) -> u64 {
    match pkt.field(name).unwrap_or_else(|| panic!("missing field {}", name)).value {
        FieldValue::U64(v) => v,
        ref other => panic!("field {} is not U64: {:?}", name, other),
    }
}

fn f_i64(pkt: &Packet, name: &str) -> i64 {
    match pkt.field(name).unwrap_or_else(|| panic!("missing field {}", name)).value {
        FieldValue::I64(v) => v,
        ref other => panic!("field {} is not I64: {:?}", name, other),
    }
}

fn f_str(pkt: &Packet, name: &str) -> String {
    match pkt.field(name).unwrap_or_else(|| panic!("missing field {}", name)).value {
        FieldValue::Str(ref s) => s.clone(),
        ref other => panic!("field {} is not Str: {:?}", name, other),
    }
}

fn f_bytes(pkt: &Packet, name: &str) -> Vec<u8> {
    match pkt.field(name).unwrap_or_else(|| panic!("missing field {}", name)).value {
        FieldValue::Bytes(ref b) => b.clone(),
        ref other => panic!("field {} is not Bytes: {:?}", name, other),
    }
}

// ---------------------------------------------------------------------------
// JSON parsing + validation
// ---------------------------------------------------------------------------

#[test]
fn parse_and_validate_valid_schema() {
    let s = schema_from(MAIN_JSON);
    assert_eq!(s.name, "myproto");
    assert_eq!(s.label, "My Protocol");
    assert_eq!(s.match_rules.ports, vec![9999]);
    assert_eq!(s.match_rules.proto.as_deref(), Some("udp"));
    assert_eq!(s.match_rules.magic.as_deref(), Some("0001"));
    assert_eq!(s.fields.len(), 10);
    assert_eq!(s.fields[0].name, "myproto.type");
    assert_eq!(s.fields[0].kind, "u16");
    assert_eq!(s.fields[0].size, Some(2));
    // t2 also validates
    schema_from(T2_JSON);
}

#[test]
fn field_names_includes_protocol_fields_and_tlv_targets() {
    let s = schema_from(MAIN_JSON);
    let names = s.field_names();
    let expected: Vec<String> = vec![
        "myproto",
        "myproto.body",
        "myproto.flags",
        "myproto.host",
        "myproto.items",
        "myproto.le",
        "myproto.mac",
        "myproto.name",
        "myproto.port",
        "myproto.src_ip",
        "myproto.tag",
        "myproto.tlv",
        "myproto.type",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(names, expected);
    // dedup: tlv target appearing in multiple map entries appears once
    let dup = schema_from(
        r#"{
          "name": "p",
          "fields": [
            {"name": "p.a", "offset": 0, "type": "u8"},
            {"name": "p.t", "offset": 1, "type": "tlv", "tlv_value_type": "u8",
             "tlv_type_map": {"1": "p.x", "2": "p.x"}}
          ]
        }"#,
    );
    let names = dup.field_names();
    assert_eq!(names.iter().filter(|n| n.as_str() == "p.x").count(), 1);
    assert!(names.contains(&"p".to_string()));
    assert!(names.contains(&"p.a".to_string()));
}

fn assert_invalid(json: &str, expect_substr: &str) {
    let s = parse_schema(json).unwrap_or_else(|e| panic!("JSON should parse: {}", e));
    let err = s.validate().expect_err("schema should be invalid");
    assert!(
        err.contains(expect_substr),
        "error {:?} should mention {:?}",
        err,
        expect_substr
    );
}

#[test]
fn validate_rejects_bad_names() {
    assert_invalid(r#"{"name": "", "fields": []}"#, "invalid");
    assert_invalid(r#"{"name": "MyProto", "fields": []}"#, "invalid");
    assert_invalid(r#"{"name": "1bad", "fields": []}"#, "invalid");
    assert_invalid(r#"{"name": "bad-name", "fields": []}"#, "invalid");
    // good names pass
    for good in ["a", "my_proto2", "x9"] {
        let json = format!(r#"{{"name": "{}", "fields": []}}"#, good);
        schema_from(&json);
    }
}

#[test]
fn validate_rejects_bad_field_names() {
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "q.x", "offset": 0, "type": "u8"}]}"#,
        "must start with 'p.'",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.", "offset": 0, "type": "u8"}]}"#,
        "must start with 'p.'",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.Upper", "offset": 0, "type": "u8"}]}"#,
        "must start with 'p.'",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p", "offset": 0, "type": "u8"}]}"#,
        "must start with 'p.'",
    );
}

#[test]
fn validate_rejects_bad_types_and_sizes() {
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "f32"}]}"#,
        "unknown type 'f32'",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "size": 4, "type": "u16"}]}"#,
        "does not match type 'u16'",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "size": 3, "type": "ipv4"}]}"#,
        "does not match type 'ipv4'",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "ascii"}]}"#,
        "requires a size",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "bytes"}]}"#,
        "requires a size",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "size": 4, "type": "rest"}]}"#,
        "variable-length",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.r", "offset": 0, "type": "rest", "count": 2}]}"#,
        "count is only valid for fixed-size",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "count": 0}]}"#,
        "count",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 9999999, "type": "u8"}]}"#,
        "out of range",
    );
}

#[test]
fn validate_rejects_bad_match_and_options() {
    assert_invalid(
        r#"{"name": "p", "match": {"magic": "zz"}, "fields": []}"#,
        "match.magic",
    );
    assert_invalid(
        r#"{"name": "p", "match": {"magic": "abc"}, "fields": []}"#,
        "odd number",
    );
    assert_invalid(
        r#"{"name": "p", "match": {"proto": "icmp"}, "fields": []}"#,
        "match.proto",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "size": 2, "type": "ascii", "mask": "0xf0"}]}"#,
        "mask is only valid for integer",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "mask": "0xzz"}]}"#,
        "mask",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "endian": "middle"}]}"#,
        "endian",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.t", "offset": 0, "type": "tlv", "tlv_type_map": {"1": "q.x"}}]}"#,
        "tlv_type_map target",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.t", "offset": 0, "type": "tlv", "tlv_type_map": {"abc": "p.x"}}]}"#,
        "tlv_type_map key",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.t", "offset": 0, "type": "tlv", "tlv_value_type": "f64"}]}"#,
        "tlv_value_type",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.t", "offset": 0, "type": "tlv", "tlv_type_size": 9}]}"#,
        "tlv_type_size",
    );
    assert!(parse_schema("{not json").is_err());
    assert!(parse_schema(r#"{"name": 42}"#).is_err());
}

// ---------------------------------------------------------------------------
// End-to-end annotation
// ---------------------------------------------------------------------------

#[test]
fn end_to_end_udp_schema_all_field_types() {
    let schema = schema_from(MAIN_JSON);
    let frame = eth_udp(12345, 9999, &payload_main());
    let cap = capture(frame, vec![schema.clone()]);
    let pkt = &cap.frames[0];

    // Layer replaced the data layer in place with same byte range.
    assert!(pkt.has_protocol("myproto"));
    assert!(!pkt.has_protocol("data"));
    let layer = pkt.layer("myproto").unwrap();
    assert_eq!(layer.name, "My Protocol");
    assert_eq!(pkt.top_protocol, "myproto");

    // frame.protocols updated.
    let protos = pkt.display("frame.protocols").unwrap().to_string();
    assert_eq!(protos, "eth:ip:udp:myproto");
    assert!(!protos.contains("data"));

    // Values.
    assert_eq!(f_u64(pkt, "myproto.type"), 1);
    assert_eq!(pkt.display("myproto.type"), Some("1"));
    assert_eq!(f_u64(pkt, "myproto.le"), 0x1234);
    assert_eq!(f_u64(pkt, "myproto.flags"), 0xA0);
    assert_eq!(f_str(pkt, "myproto.src_ip"), "10.1.2.3");
    assert_eq!(f_str(pkt, "myproto.mac"), "00:11:22:33:44:55");
    assert_eq!(f_str(pkt, "myproto.name"), "alice");
    assert_eq!(f_str(pkt, "myproto.tag"), "TAG1");

    // count: three values under the same field name.
    let items: Vec<u64> = pkt
        .fields("myproto.items")
        .filter_map(|f| match f.value {
            FieldValue::U64(v) => Some(v),
            _ => None,
        })
        .collect();
    assert_eq!(items, vec![100, 200, 300]);

    // rest: all remaining bytes from offset 31, as Bytes.
    let body = f_bytes(pkt, "myproto.body");
    assert_eq!(body.len(), 14);
    assert_eq!(body[0], 1);
    assert!(pkt.display("myproto.body").unwrap().starts_with("14 bytes (0x"));

    // tlv mapped fields, unmapped type 99 skipped.
    assert_eq!(f_str(pkt, "myproto.host"), "x");
    assert_eq!(f_str(pkt, "myproto.port"), "8080");
    assert!(pkt.fields("myproto.port").count() == 1);
    assert_eq!(layer.fields.len(), 13); // type,le,flags,src_ip,mac,name,tag,3 items,body,host,port

    // Every emitted field carries the schema protocol.
    assert!(layer.fields.iter().all(|f| f.protocol == "myproto"));

    // Layer byte range matches the original payload range (eth 14 + ip 20 + udp 8 = 42).
    assert_eq!(layer.start, 42);
    assert_eq!(layer.end, 42 + 45);
}

#[test]
fn end_to_end_t2_variable_types() {
    let schema = schema_from(T2_JSON);
    let frame = eth_udp(12000, 9998, &payload_t2());
    let cap = capture(frame, vec![schema]);
    let pkt = &cap.frames[0];

    assert_eq!(f_str(pkt, "t2.cstr"), "hi");
    assert_eq!(f_str(pkt, "t2.p16"), "abc");
    assert_eq!(f_str(pkt, "t2.hex"), "1a2b");
    assert_eq!(f_bytes(pkt, "t2.raw"), vec![0xdeu8, 0xad]);
    assert_eq!(f_str(pkt, "t2.v6"), "2001:db8:0:0:0:0:0:1");
    assert_eq!(f_i64(pkt, "t2.s32"), -2);
    assert_eq!(f_u64(pkt, "t2.port"), 8080);
}

#[test]
fn determinism_two_runs_same_json() {
    let schema = schema_from(MAIN_JSON);
    let run = || {
        let frame = eth_udp(12345, 9999, &payload_main());
        let cap = capture(frame, vec![schema.clone()]);
        serde_json::to_string(&cap.frames).unwrap()
    };
    let a = run();
    let b = run();
    assert_eq!(a, b);
    assert!(a.contains("myproto.host"));
}

#[test]
fn filter_integration_with_extra_fields() {
    let schema = schema_from(MAIN_JSON);
    let frame = eth_udp(12345, 9999, &payload_main());
    let cap = capture(frame, vec![schema.clone()]);
    let pkt = &cap.frames[0];

    let names = schema.field_names();
    let f = CompiledFilter::compile_with_extra_fields(
        r#"myproto.type == 1 && myproto.host == "x""#,
        &names,
    )
    .expect("compiled with schema fields");
    assert!(f.matches(pkt));

    // Bare protocol presence check works via extra allowlist too.
    let proto_f =
        CompiledFilter::compile_with_extra_fields("myproto", &names).expect("protocol name allowed");
    assert!(proto_f.matches(pkt));

    // A filter that does not match.
    let no = CompiledFilter::compile_with_extra_fields(
        r#"myproto.type == 2 && myproto.host == "x""#,
        &names,
    )
    .unwrap();
    assert!(!no.matches(pkt));

    // Plain compile rejects the schema field as unknown.
    let err = CompiledFilter::compile(r#"myproto.type == 1"#).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("unknown field"), "unexpected error: {}", msg);
}

#[test]
fn select_like_field_access() {
    let schema = schema_from(MAIN_JSON);
    let frame = eth_udp(12345, 9999, &payload_main());
    let cap = capture(frame, vec![schema]);
    let pkt = &cap.frames[0];

    let host = pkt.field("myproto.host").expect("myproto.host accessible");
    assert_eq!(host.value, FieldValue::Str("x".to_string()));
    // TLV-mapped fields take the declared label when declared, else the target name.
    assert_eq!(host.label, "myproto.host");
    assert_eq!(pkt.display("myproto.name"), Some("alice"));
    assert_eq!(pkt.field("myproto.type").unwrap().label, "Type");
}

// ---------------------------------------------------------------------------
// Match rules
// ---------------------------------------------------------------------------

#[test]
fn match_ports_mismatch_untouched() {
    let schema = schema_from(MAIN_JSON);
    let frame = eth_udp(12345, 8888, &payload_main());
    let cap = capture(frame, vec![schema]);
    assert_untouched(&cap.frames[0]);
}

#[test]
fn match_magic_mismatch_untouched() {
    let schema = schema_from(MAIN_JSON);
    let mut payload = payload_main();
    payload[0] = 0xff;
    let frame = eth_udp(12345, 9999, &payload);
    let cap = capture(frame, vec![schema]);
    assert_untouched(&cap.frames[0]);
}

#[test]
fn match_proto_mismatch_untouched() {
    // Schema wants UDP; frame is TCP on the matching port.
    let schema = schema_from(MAIN_JSON);
    let frame = eth_tcp(12345, 9999, &payload_main());
    let cap = capture(frame, vec![schema]);
    assert_untouched(&cap.frames[0]);

    // Schema wants TCP; frame is UDP.
    let tcp_schema = schema_from(
        r#"{
          "name": "tcpdemo",
          "match": {"ports": [9997], "proto": "tcp"},
          "fields": [{"name": "tcpdemo.v", "offset": 0, "type": "u8"}]
        }"#,
    );
    let payload = vec![0x42u8];
    let cap = capture(eth_udp(12345, 9997, &payload), vec![tcp_schema.clone()]);
    assert_untouched(&cap.frames[0]);

    // Same schema matches a TCP frame on that port.
    let cap = capture(eth_tcp(12345, 9997, &payload), vec![tcp_schema]);
    let pkt = &cap.frames[0];
    assert!(pkt.has_protocol("tcpdemo"));
    assert_eq!(f_u64(pkt, "tcpdemo.v"), 0x42);
    assert!(pkt.display("frame.protocols").unwrap().contains("tcp:tcpdemo"));
}

#[test]
fn match_proto_any_matches_without_transport_requirement() {
    let schema = schema_from(
        r#"{
          "name": "anyproto",
          "match": {"proto": "any"},
          "fields": [{"name": "anyproto.v", "offset": 0, "type": "u8"}]
        }"#,
    );
    let frame = eth_udp(12345, 8888, &[0x07]);
    let cap = capture(frame, vec![schema]);
    let pkt = &cap.frames[0];
    assert!(pkt.has_protocol("anyproto"));
    assert_eq!(f_u64(pkt, "anyproto.v"), 7);
}

#[test]
fn frame_without_data_layer_untouched() {
    let schema = schema_from(MAIN_JSON);
    // UDP with empty payload: no data layer is created.
    let frame = eth_udp(12345, 9999, &[]);
    let cap = capture(frame, vec![schema]);
    let pkt = &cap.frames[0];
    assert!(!pkt.has_protocol("myproto"));
    assert!(!pkt.has_protocol("data"));
    assert_eq!(pkt.top_protocol, "udp");
}

// ---------------------------------------------------------------------------
// Malformed payloads / fallbacks
// ---------------------------------------------------------------------------

#[test]
fn malformed_truncated_payload_untouched_no_panic() {
    let schema = schema_from(MAIN_JSON);
    // Truncate inside the fixed fields (after magic bytes + type).
    let payload = payload_main()[..6].to_vec();
    let frame = eth_udp(12345, 9999, &payload);
    let cap = capture(frame, vec![schema.clone()]);
    assert_untouched(&cap.frames[0]);

    // Truncated inside the TLV stream.
    let mut payload = payload_main();
    payload.truncate(36); // tlv header for type 2 present, value cut short
    let cap = capture(eth_udp(12345, 9999, &payload), vec![schema]);
    assert_untouched(&cap.frames[0]);
}

#[test]
fn malformed_schema_falls_through_to_next_matching_schema() {
    let bad = schema_from(
        r#"{
          "name": "big",
          "match": {"ports": [9999], "proto": "udp"},
          "fields": [{"name": "big.v", "offset": 100, "type": "u8"}]
        }"#,
    );
    let good = schema_from(
        r#"{
          "name": "small",
          "match": {"ports": [9999], "proto": "udp"},
          "fields": [{"name": "small.v", "offset": 0, "type": "u8"}]
        }"#,
    );
    let cap = capture(eth_udp(12345, 9999, &[0x00, 0x01]), vec![bad, good]);
    let pkt = &cap.frames[0];
    assert!(pkt.has_protocol("small"));
    assert!(!pkt.has_protocol("big"));
    assert_eq!(f_u64(pkt, "small.v"), 0);
    assert_eq!(pkt.top_protocol, "small");
}

#[test]
fn invalid_schema_in_options_is_skipped() {
    let bad = parse_schema(r#"{"name": "Bad", "fields": []}"#).unwrap();
    assert!(bad.validate().is_err());
    let good = schema_from(MAIN_JSON);
    let cap = capture(eth_udp(12345, 9999, &payload_main()), vec![bad, good]);
    assert!(cap.frames[0].has_protocol("myproto"));
}

// ---------------------------------------------------------------------------
// Fast path
// ---------------------------------------------------------------------------

#[test]
fn empty_schemas_fast_path_leaves_frames_identical() {
    let frame = eth_udp(12345, 9999, &payload_main());
    let cap_default = Capture::from_raw("schema-tests".to_string(), vec![raw(1, frame.clone())]);
    let cap_empty = capture(frame, vec![]);
    assert_eq!(
        serde_json::to_string(&cap_default.frames).unwrap(),
        serde_json::to_string(&cap_empty.frames).unwrap()
    );

    // Calling annotate directly with empty schemas is a no-op.
    let mut frames = cap_default.frames.clone();
    let before = serde_json::to_string(&frames).unwrap();
    annotate(&mut frames, &CaptureOptions::default());
    annotate(&mut frames, &options_with(vec![]));
    assert_eq!(serde_json::to_string(&frames).unwrap(), before);
    assert_untouched(&frames[0]);
}
