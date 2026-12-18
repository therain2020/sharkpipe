//! Tests for DDL v2 (M26): protocol description language extensions on top of
//! the v1 JSON schema format (`if`, `switch`, `length_from`, `count_from`,
//! `enum_map`, `bits`, nested blocks, `tlv_delta` options) plus the built-in
//! `schemas/coap.json` and `schemas/example_ddl_v2.json` DDL files.
//!
//! All schemas are loaded through the public `ProtoSchema` API and exercised
//! end-to-end through `Capture::from_raw_with_options` /
//! `Capture::from_bytes_with_options`. Outputs must be deterministic and
//! truncated/unknown input must never panic.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::capture::{Capture, CaptureOptions};
use sharkpipe_core::filter::CompiledFilter;
use sharkpipe_core::schema::{parse_schema, ProtoSchema};
use sharkpipe_core::types::{FieldValue, Packet, RawFrame};

const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const SRC_IP: [u8; 4] = [10, 0, 0, 1];
const DST_IP: [u8; 4] = [10, 0, 0, 2];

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
    v[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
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

fn eth_udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    eth(
        DST_MAC,
        SRC_MAC,
        0x0800,
        &ipv4(SRC_IP, DST_IP, 17, &udp(sport, dport, payload)),
    )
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
    let cap = Capture::from_raw_with_options("ddl-v2-tests".to_string(), vec![raw(1, frame)], &opts);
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

/// Minimal classic pcap (little-endian, microsecond timestamps, Ethernet).
fn pcap_bytes(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    v.extend_from_slice(&2u16.to_le_bytes());
    v.extend_from_slice(&4u16.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes()); // thiszone
    v.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    v.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    v.extend_from_slice(&1u32.to_le_bytes()); // link type Ethernet
    for (i, f) in frames.iter().enumerate() {
        let ts = 1_700_000_000u32 + i as u32;
        v.extend_from_slice(&ts.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&(f.len() as u32).to_le_bytes());
        v.extend_from_slice(&(f.len() as u32).to_le_bytes());
        v.extend_from_slice(f);
    }
    v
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
    match pkt
        .field(name)
        .unwrap_or_else(|| panic!("missing field {}", name))
        .value
    {
        FieldValue::U64(v) => v,
        ref other => panic!("field {} is not U64: {:?}", name, other),
    }
}

fn f_i64(pkt: &Packet, name: &str) -> i64 {
    match pkt
        .field(name)
        .unwrap_or_else(|| panic!("missing field {}", name))
        .value
    {
        FieldValue::I64(v) => v,
        ref other => panic!("field {} is not I64: {:?}", name, other),
    }
}

fn f_str(pkt: &Packet, name: &str) -> String {
    match pkt
        .field(name)
        .unwrap_or_else(|| panic!("missing field {}", name))
        .value
    {
        FieldValue::Str(ref s) => s.clone(),
        ref other => panic!("field {} is not Str: {:?}", name, other),
    }
}

fn f_bytes(pkt: &Packet, name: &str) -> Vec<u8> {
    match pkt
        .field(name)
        .unwrap_or_else(|| panic!("missing field {}", name))
        .value
    {
        FieldValue::Bytes(ref b) => b.clone(),
        ref other => panic!("field {} is not Bytes: {:?}", name, other),
    }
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

// ---------------------------------------------------------------------------
// Schemas
// ---------------------------------------------------------------------------

const IF_JSON: &str = r#"{
  "name": "cond",
  "match": {"ports": [9101], "proto": "udp"},
  "fields": [
    {"name": "cond.flag", "offset": 0, "type": "u8"},
    {"name": "cond.name", "offset": 1, "size": 2, "type": "ascii"},
    {"name": "cond.eq_field", "offset": 3, "type": "u8", "if": {"field": "cond.flag", "op": "eq", "value": 1}},
    {"name": "cond.ne_field", "offset": 4, "type": "u8", "if": {"field": "cond.flag", "op": "ne", "value": 1}},
    {"name": "cond.exists_field", "offset": 5, "type": "u8", "if": {"field": "cond.flag", "op": "exists"}},
    {"name": "cond.nested_exists", "offset": 6, "type": "u8", "if": {"field": "cond.eq_field", "op": "exists"}},
    {"name": "cond.str_eq", "offset": 7, "type": "u8", "if": {"field": "cond.name", "op": "eq", "value": "hi"}},
    {"name": "cond.ne_missing", "offset": 0, "type": "u8", "if": {"field": "cond.eq_field", "op": "ne", "value": 0}}
  ]
}"#;

const SWITCH_JSON: &str = r#"{
  "name": "sw",
  "match": {"ports": [9102], "proto": "udp"},
  "fields": [
    {"name": "sw.kind", "offset": 0, "type": "u8"},
    {"name": "sw.body", "type": "switch", "switch_on": "sw.kind", "offset": 1,
     "cases": {
       "1": {"fields": [
         {"name": "sw.a", "offset": 0, "type": "u16", "endian": "big"},
         {"name": "sw.b", "offset": 2, "type": "u8"}
       ]},
       "2": {"fields": [
         {"name": "sw.seq", "type": "u8"}
       ]}
     },
     "default": {"fields": [
       {"name": "sw.raw", "offset": 0, "size": 2, "type": "bytes"}
     ]}
    }
  ]
}"#;

const SWITCH_CURSOR_JSON: &str = r#"{
  "name": "sw2",
  "match": {"ports": [9103], "proto": "udp"},
  "fields": [
    {"name": "sw2.kind", "offset": 0, "type": "u8"},
    {"name": "sw2.body", "type": "switch", "switch_on": "sw2.kind", "cases": {
      "5": {"fields": [{"name": "sw2.v", "type": "u8"}]},
      "6": {"fields": [{"name": "sw2.v", "type": "u8"}]}
    }}
  ]
}"#;

const LEN_JSON: &str = r#"{
  "name": "lf",
  "match": {"ports": [9104], "proto": "udp"},
  "fields": [
    {"name": "lf.n", "offset": 0, "type": "u8"},
    {"name": "lf.data", "type": "bytes", "length_from": "lf.n"},
    {"name": "lf.text", "type": "ascii", "length_from": "lf.n"},
    {"name": "lf.utext", "type": "utf8", "length_from": "lf.n"},
    {"name": "lf.hexstr", "type": "hex", "length_from": "lf.n"}
  ]
}"#;

const LEN_OFFSET_JSON: &str = r#"{
  "name": "lfo",
  "match": {"ports": [9114], "proto": "udp"},
  "fields": [
    {"name": "lfo.n", "offset": 0, "type": "u8"},
    {"name": "lfo.data", "offset": 3, "type": "bytes", "length_from": "lfo.n"}
  ]
}"#;

const LEN_BIG_JSON: &str = r#"{
  "name": "lfb",
  "match": {"ports": [9104], "proto": "udp"},
  "fields": [
    {"name": "lfb.n", "offset": 0, "type": "u32", "endian": "big"},
    {"name": "lfb.data", "offset": 4, "type": "bytes", "length_from": "lfb.n"}
  ]
}"#;

const COUNT_JSON: &str = r#"{
  "name": "cf",
  "match": {"ports": [9105], "proto": "udp"},
  "fields": [
    {"name": "cf.n", "offset": 0, "type": "u8"},
    {"name": "cf.items", "offset": 1, "type": "u16", "endian": "big", "count_from": "cf.n"},
    {"name": "cf.tail", "offset": 7, "type": "u8"}
  ]
}"#;

const COUNT_BIG_JSON: &str = r#"{
  "name": "cfb",
  "match": {"ports": [9105], "proto": "udp"},
  "fields": [
    {"name": "cfb.n", "offset": 0, "type": "u16", "endian": "big"},
    {"name": "cfb.items", "offset": 2, "type": "u8", "count_from": "cfb.n"}
  ]
}"#;

const ENUM_JSON: &str = r#"{
  "name": "en",
  "match": {"ports": [9106], "proto": "udp"},
  "fields": [
    {"name": "en.t", "offset": 0, "type": "u8", "enum_map": {"0": "CON", "1": "NON", "0x10": "EXT"}},
    {"name": "en.s", "offset": 1, "type": "i8", "enum_map": {"-1": "neg", "2": "two"}},
    {"name": "en.vals", "offset": 2, "type": "u8"}
  ]
}"#;

const BITS_JSON: &str = r#"{
  "name": "bt",
  "match": {"ports": [9107], "proto": "udp"},
  "fields": [
    {"name": "bt.cfg", "offset": 0, "type": "u16", "endian": "big",
     "bits": [
       {"name": "flag", "lsb": 0, "len": 1},
       {"name": "mode", "lsb": 1, "len": 3},
       {"name": "code", "lsb": 4, "len": 4},
       {"name": "hi", "lsb": 8, "len": 8, "label": "High Byte"}
     ]},
    {"name": "bt.after", "offset": 2, "type": "u8"}
  ]
}"#;

const BLOCK_JSON: &str = r#"{
  "name": "blk",
  "match": {"ports": [9108], "proto": "udp"},
  "fields": [
    {"name": "blk.head", "type": "block", "offset": 0, "fields": [
      {"name": "blk.a", "type": "u8"},
      {"name": "blk.b", "type": "u8"},
      {"name": "blk.inner", "type": "block", "fields": [
        {"name": "blk.c", "type": "u16", "endian": "little"},
        {"name": "blk.d", "offset": 0, "type": "u8"}
      ]},
      {"name": "blk.e", "type": "u8"}
    ]},
    {"name": "blk.pre", "offset": 0, "type": "u8"},
    {"name": "blk.rest", "offset": 5, "type": "rest"}
  ]
}"#;

// ---------------------------------------------------------------------------
// Conditional fields (`if`)
// ---------------------------------------------------------------------------

#[test]
fn ddl_v2_if_eq_ne_exists() {
    let schema = schema_from(IF_JSON);

    // flag == 1, name == "hi": eq/ne/exists all evaluated against earlier fields.
    let p = vec![1u8, b'h', b'i', 10, 20, 30, 40, 50];
    let cap = capture(eth_udp(40000, 9101, &p), vec![schema.clone()]);
    let pkt = &cap.frames[0];
    assert!(pkt.has_protocol("cond"));
    assert_eq!(f_u64(pkt, "cond.flag"), 1);
    assert_eq!(f_u64(pkt, "cond.eq_field"), 10);
    assert!(pkt.field("cond.ne_field").is_none());
    assert_eq!(f_u64(pkt, "cond.exists_field"), 30);
    assert_eq!(f_u64(pkt, "cond.nested_exists"), 40);
    assert_eq!(f_u64(pkt, "cond.str_eq"), 50);
    // ne against a field that exists: flag == 0 (byte 0) != 0 -> emitted.
    assert_eq!(f_u64(pkt, "cond.ne_missing"), 1);

    // flag == 0, name == "no": opposite branches.
    let p = vec![0u8, b'n', b'o', 10, 20, 30, 40, 50];
    let cap = capture(eth_udp(40000, 9101, &p), vec![schema]);
    let pkt = &cap.frames[0];
    assert!(pkt.field("cond.eq_field").is_none());
    assert_eq!(f_u64(pkt, "cond.ne_field"), 20);
    assert_eq!(f_u64(pkt, "cond.exists_field"), 30);
    assert!(pkt.field("cond.nested_exists").is_none());
    assert!(pkt.field("cond.str_eq").is_none());
    // ne against a field that was never emitted: condition does not hold.
    assert!(pkt.field("cond.ne_missing").is_none());
}

#[test]
fn ddl_v2_validate_rejects_bad_conditions() {
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.f", "offset": 0, "type": "u8"},
            {"name": "p.x", "offset": 1, "type": "u8", "if": {"field": "p.f", "op": "lt", "value": 1}}
        ]}"#,
        "if.op",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.f", "offset": 0, "type": "u8"},
            {"name": "p.x", "offset": 1, "type": "u8", "if": {"field": "p.f", "op": "eq"}}
        ]}"#,
        "value",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.f", "offset": 0, "type": "u8"},
            {"name": "p.x", "offset": 1, "type": "u8", "if": {"field": "p.f", "op": "eq", "value": [1]}}
        ]}"#,
        "if.value",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.x", "offset": 1, "type": "u8", "if": {"field": "p.nope", "op": "exists"}}
        ]}"#,
        "earlier",
    );
    // Referencing a field declared later is rejected.
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.x", "offset": 1, "type": "u8", "if": {"field": "p.f", "op": "exists"}},
            {"name": "p.f", "offset": 0, "type": "u8"}
        ]}"#,
        "earlier",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.f", "offset": 0, "type": "u8"},
            {"name": "p.x", "offset": 1, "type": "u8", "if": {"field": "", "op": "exists"}}
        ]}"#,
        "if.field",
    );
    // exists with and without value both validate; bool/string values validate.
    schema_from(
        r#"{"name": "p", "fields": [
            {"name": "p.f", "offset": 0, "type": "u8"},
            {"name": "p.a", "offset": 1, "type": "u8", "if": {"field": "p.f", "op": "exists"}},
            {"name": "p.b", "offset": 2, "type": "u8", "if": {"field": "p.f", "op": "eq", "value": true}},
            {"name": "p.c", "offset": 3, "type": "u8", "if": {"field": "p.f", "op": "ne", "value": "x"}}
        ]}"#,
    );
}

// ---------------------------------------------------------------------------
// Value dispatch (`switch`)
// ---------------------------------------------------------------------------

#[test]
fn ddl_v2_switch_cases_and_default() {
    let schema = schema_from(SWITCH_JSON);

    // Case "1": nested offsets relative to block start (offset 1).
    let p = vec![1u8, 0x00, 0x0A, 0x55];
    let cap = capture(eth_udp(40000, 9102, &p), vec![schema.clone()]);
    let pkt = &cap.frames[0];
    assert_eq!(f_u64(pkt, "sw.kind"), 1);
    assert_eq!(f_u64(pkt, "sw.a"), 10);
    assert_eq!(f_u64(pkt, "sw.b"), 0x55);
    assert!(pkt.field("sw.seq").is_none());
    assert!(pkt.field("sw.raw").is_none());

    // Case "2": nested field without offset decodes sequentially at block start.
    let p = vec![2u8, 0x77];
    let cap = capture(eth_udp(40000, 9102, &p), vec![schema.clone()]);
    let pkt = &cap.frames[0];
    assert_eq!(f_u64(pkt, "sw.seq"), 0x77);
    assert!(pkt.field("sw.a").is_none());
    assert!(pkt.field("sw.raw").is_none());

    // Unmatched value falls back to `default`.
    let p = vec![9u8, 0xDE, 0xAD];
    let cap = capture(eth_udp(40000, 9102, &p), vec![schema]);
    let pkt = &cap.frames[0];
    assert_eq!(f_bytes(pkt, "sw.raw"), vec![0xDEu8, 0xAD]);
    assert!(pkt.field("sw.a").is_none());
    assert!(pkt.field("sw.seq").is_none());
}

#[test]
fn ddl_v2_switch_uses_current_offset() {
    // No offset on the switch at the root: it decodes at the running cursor
    // (after sw2.kind), and nested fields with no offset continue from there.
    let schema = schema_from(SWITCH_CURSOR_JSON);
    let cap = capture(eth_udp(40000, 9103, &[5u8, 0x2A]), vec![schema.clone()]);
    let pkt = &cap.frames[0];
    assert_eq!(f_u64(pkt, "sw2.kind"), 5);
    assert_eq!(f_u64(pkt, "sw2.v"), 0x2A);

    // Unmatched case without default: switch emits nothing, no error.
    let cap = capture(eth_udp(40000, 9103, &[9u8, 0x2A]), vec![schema]);
    let pkt = &cap.frames[0];
    assert_eq!(f_u64(pkt, "sw2.kind"), 9);
    assert!(pkt.field("sw2.v").is_none());
    assert_eq!(pkt.layers.iter().find(|l| l.protocol == "sw2").unwrap().fields.len(), 1);
}

#[test]
fn ddl_v2_validate_rejects_bad_switches() {
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.k", "offset": 0, "type": "u8"},
            {"name": "p.s", "type": "switch", "cases": {"1": {"fields": []}}}
        ]}"#,
        "switch_on",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.s", "type": "switch", "switch_on": "p.k", "cases": {"1": {"fields": []}}},
            {"name": "p.k", "offset": 0, "type": "u8"}
        ]}"#,
        "earlier",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.k", "offset": 0, "type": "u8"},
            {"name": "p.s", "type": "switch", "switch_on": "p.k"}
        ]}"#,
        "cases",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.k", "offset": 0, "type": "u8"},
            {"name": "p.s", "type": "switch", "switch_on": "p.k", "cases": {}}
        ]}"#,
        "cases",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.k", "offset": 0, "type": "u8"},
            {"name": "p.s", "type": "switch", "switch_on": "p.k", "cases": {"abc": {"fields": []}}}
        ]}"#,
        "cases key",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.k", "offset": 0, "type": "u8"},
            {"name": "p.s", "type": "switch", "switch_on": "p.k", "cases": {"1": {"fields": []}, "0x1": {"fields": []}}}
        ]}"#,
        "duplicate",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.k", "offset": 0, "type": "u8"},
            {"name": "p.s", "type": "switch", "switch_on": "p.k", "cases": {"1": {}}}
        ]}"#,
        "fields",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.k", "offset": 0, "type": "u8"},
            {"name": "p.s", "type": "switch", "switch_on": "p.k", "default": {}}
        ]}"#,
        "fields",
    );
    // switch-only keys on a plain field.
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.k", "offset": 0, "type": "u8"},
            {"name": "p.x", "offset": 1, "type": "u8", "switch_on": "p.k"}
        ]}"#,
        "switch",
    );
    // Nested fields still follow the schema naming rules.
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.k", "offset": 0, "type": "u8"},
            {"name": "p.s", "type": "switch", "switch_on": "p.k", "cases": {"1": {"fields": [
                {"name": "q.bad", "offset": 0, "type": "u8"}
            ]}}}
        ]}"#,
        "must start with 'p.'",
    );
}

// ---------------------------------------------------------------------------
// Length / count references
// ---------------------------------------------------------------------------

#[test]
fn ddl_v2_length_from() {
    let schema = schema_from(LEN_JSON);
    // n=2: bytes, ascii, utf8, hex each consume 2 bytes sequentially.
    let mut p = vec![2u8];
    p.extend_from_slice(&[0xDE, 0xAD]);
    p.extend_from_slice(b"hi");
    p.extend_from_slice(b"ok");
    p.extend_from_slice(&[0x01, 0x02]);
    let cap = capture(eth_udp(40000, 9104, &p), vec![schema.clone()]);
    let pkt = &cap.frames[0];
    assert_eq!(f_u64(pkt, "lf.n"), 2);
    assert_eq!(f_bytes(pkt, "lf.data"), vec![0xDEu8, 0xAD]);
    assert_eq!(f_str(pkt, "lf.text"), "hi");
    assert_eq!(f_str(pkt, "lf.utext"), "ok");
    assert_eq!(f_str(pkt, "lf.hexstr"), "0102");

    // n=0: zero-length fields are emitted empty.
    let cap = capture(eth_udp(40000, 9104, &[0u8]), vec![schema.clone()]);
    let pkt = &cap.frames[0];
    assert_eq!(f_bytes(pkt, "lf.data"), Vec::<u8>::new());
    assert_eq!(f_str(pkt, "lf.text"), "");
    assert_eq!(f_str(pkt, "lf.hexstr"), "");

    // Explicit offset still works alongside length_from.
    let schema_off = schema_from(LEN_OFFSET_JSON);
    let cap = capture(
        eth_udp(40000, 9114, &[2u8, 0xEE, 0xFF, 0xAA, 0xBB]),
        vec![schema_off],
    );
    let pkt = &cap.frames[0];
    assert_eq!(f_bytes(pkt, "lfo.data"), vec![0xAAu8, 0xBB]);
}

#[test]
fn ddl_v2_length_from_bounds_and_truncation() {
    let schema = schema_from(LEN_JSON);
    // Claimed length exceeds payload: schema is skipped, frame untouched.
    let p = vec![5u8, 1, 2];
    let cap = capture(eth_udp(40000, 9104, &p), vec![schema.clone()]);
    assert_untouched(&cap.frames[0]);

    // Every prefix of a valid payload decodes without panicking.
    let mut full = vec![2u8];
    full.extend_from_slice(&[1, 2, b'a', b'b', b'c', b'd', b'1', b'2']);
    for n in 0..=full.len() {
        let cap = capture(eth_udp(40000, 9104, &full[..n]), vec![schema.clone()]);
        if n == 0 {
            assert_eq!(cap.frames[0].top_protocol, "udp");
            continue;
        }
        assert!(cap.frames[0].has_protocol("lf") || cap.frames[0].has_protocol("data"));
    }

    // Referenced length above MAX_FIELD_SIZE (65535) is rejected.
    let schema_big = schema_from(LEN_BIG_JSON);
    let p = vec![0u8, 1, 0x11, 0x70]; // 0x00011170 = 70000
    let cap = capture(eth_udp(40000, 9104, &p), vec![schema_big]);
    assert_untouched(&cap.frames[0]);
}

#[test]
fn ddl_v2_count_from() {
    let schema = schema_from(COUNT_JSON);
    // n=2 -> two u16 big-endian items at offset 1..5, tail at offset 7.
    let p = vec![2u8, 0, 1, 0, 2, 0, 0, 9];
    let cap = capture(eth_udp(40000, 9105, &p), vec![schema.clone()]);
    let pkt = &cap.frames[0];
    let items: Vec<u64> = pkt
        .fields("cf.items")
        .filter_map(|f| match f.value {
            FieldValue::U64(v) => Some(v),
            _ => None,
        })
        .collect();
    assert_eq!(items, vec![1, 2]);
    assert_eq!(f_u64(pkt, "cf.tail"), 9);

    // n=0 -> no items emitted; following fields still decode.
    let p = vec![0u8, 0, 0, 0, 0, 0, 0, 9];
    let cap = capture(eth_udp(40000, 9105, &p), vec![schema.clone()]);
    let pkt = &cap.frames[0];
    assert_eq!(pkt.fields("cf.items").count(), 0);
    assert_eq!(f_u64(pkt, "cf.tail"), 9);

    // Count exceeds payload: untouched, no panic.
    let p = vec![5u8, 0, 1];
    let cap = capture(eth_udp(40000, 9105, &p), vec![schema.clone()]);
    assert_untouched(&cap.frames[0]);

    // Count_from above MAX_COUNT (1024) is rejected.
    let schema_big = schema_from(COUNT_BIG_JSON);
    let p = vec![0x07u8, 0xD0, 1, 2, 3, 4]; // 2000
    let cap = capture(eth_udp(40000, 9105, &p), vec![schema_big]);
    assert_untouched(&cap.frames[0]);
}

#[test]
fn ddl_v2_validate_rejects_bad_length_and_count() {
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.n", "offset": 0, "type": "u8"},
            {"name": "p.x", "offset": 1, "type": "u8", "length_from": "p.n"}
        ]}"#,
        "length_from",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.x", "offset": 1, "type": "bytes", "length_from": "p.n"}
        ]}"#,
        "earlier",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.n", "offset": 0, "size": 2, "type": "ascii"},
            {"name": "p.x", "offset": 2, "type": "bytes", "length_from": "p.n"}
        ]}"#,
        "integer",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.n", "offset": 0, "type": "u8"},
            {"name": "p.x", "offset": 1, "size": 2, "type": "bytes", "length_from": "p.n"}
        ]}"#,
        "mutually exclusive",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.n", "offset": 0, "type": "u8"},
            {"name": "p.x", "offset": 1, "type": "rest", "count_from": "p.n"}
        ]}"#,
        "count_from",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.x", "offset": 1, "type": "u8", "count_from": "p.n"}
        ]}"#,
        "earlier",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.n", "offset": 0, "type": "u8"},
            {"name": "p.x", "offset": 1, "type": "u8", "count": 2, "count_from": "p.n"}
        ]}"#,
        "mutually exclusive",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [
            {"name": "p.n", "offset": 0, "size": 1, "type": "ascii"},
            {"name": "p.x", "offset": 1, "type": "u8", "count_from": "p.n"}
        ]}"#,
        "integer",
    );
}

// ---------------------------------------------------------------------------
// Enum labels
// ---------------------------------------------------------------------------

#[test]
fn ddl_v2_enum_map_display() {
    let schema = schema_from(ENUM_JSON);
    let cap = capture(
        eth_udp(40000, 9106, &[0x10u8, 0xFF, 0x01]),
        vec![schema.clone()],
    );
    let pkt = &cap.frames[0];
    // Value stays numeric; display becomes the mapped label (hex key accepted).
    assert_eq!(f_u64(pkt, "en.t"), 0x10);
    assert_eq!(pkt.display("en.t"), Some("EXT"));
    assert_eq!(f_i64(pkt, "en.s"), -1);
    assert_eq!(pkt.display("en.s"), Some("neg"));
    // Unmapped field keeps the plain decimal display.
    assert_eq!(f_u64(pkt, "en.vals"), 1);
    assert_eq!(pkt.display("en.vals"), Some("1"));

    // Unmapped enum value falls back to decimal.
    let cap = capture(eth_udp(40000, 9106, &[0x07u8, 0x02, 0x00]), vec![schema]);
    let pkt = &cap.frames[0];
    assert_eq!(f_u64(pkt, "en.t"), 7);
    assert_eq!(pkt.display("en.t"), Some("7"));
    assert_eq!(pkt.display("en.s"), Some("two"));
}

#[test]
fn ddl_v2_validate_rejects_bad_enum_and_bits() {
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "size": 1, "type": "ascii", "enum_map": {"0": "zero"}}]}"#,
        "enum_map",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "enum_map": {"abc": "x"}}]}"#,
        "enum_map key",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "enum_map": {"0": ""}}]}"#,
        "enum_map label",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "enum_map": {"-1": "neg"}}]}"#,
        "enum_map key",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "size": 1, "type": "ascii", "bits": [{"name": "b", "lsb": 0, "len": 1}]}]}"#,
        "bits",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "bits": [{"name": "b", "lsb": 0, "len": 0}]}]}"#,
        "len",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u16", "bits": [{"name": "b", "lsb": 0, "len": 65}]}]}"#,
        "len",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "bits": [{"name": "b", "lsb": 64, "len": 1}]}]}"#,
        "lsb",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u16", "bits": [{"name": "b", "lsb": 60, "len": 8}]}]}"#,
        "exceeds 64",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "bits": [{"name": "Bad-Name", "lsb": 0, "len": 1}]}]}"#,
        "bit name",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "bits": [
            {"name": "b", "lsb": 0, "len": 1}, {"name": "b", "lsb": 1, "len": 1}
        ]}]}"#,
        "duplicate",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "size": 1, "type": "ascii", "shift": 1}]}"#,
        "shift",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "shift": 64}]}"#,
        "shift",
    );
}

// ---------------------------------------------------------------------------
// Bit fields
// ---------------------------------------------------------------------------

#[test]
fn ddl_v2_bits() {
    let schema = schema_from(BITS_JSON);
    // 0x1234: flag = bit0 = 0, mode = bits1..3 = 0b010 = 2, code = bits4..7 = 3,
    // hi = bits8..15 = 0x12.
    let cap = capture(
        eth_udp(40000, 9107, &[0x12u8, 0x34, 0x99]),
        vec![schema.clone()],
    );
    let pkt = &cap.frames[0];
    assert_eq!(f_u64(pkt, "bt.cfg"), 0x1234);
    assert_eq!(f_u64(pkt, "bt.cfg.flag"), 0);
    assert_eq!(f_u64(pkt, "bt.cfg.mode"), 2);
    assert_eq!(f_u64(pkt, "bt.cfg.code"), 3);
    assert_eq!(f_u64(pkt, "bt.cfg.hi"), 0x12);
    assert_eq!(pkt.display("bt.cfg.hi"), Some("18"));
    let hi = pkt.field("bt.cfg.hi").unwrap();
    assert_eq!(hi.label, "High Byte");
    assert_eq!(f_u64(pkt, "bt.after"), 0x99);

    // Full dotted prefix is used when the integer field name is longer.
    let cap = capture(
        eth_udp(40000, 9107, &[0xFFu8, 0xFF, 0x00]),
        vec![schema],
    );
    let pkt = &cap.frames[0];
    assert_eq!(f_u64(pkt, "bt.cfg.flag"), 1);
    assert_eq!(f_u64(pkt, "bt.cfg.mode"), 7);
    assert_eq!(f_u64(pkt, "bt.cfg.code"), 0xF);
    assert_eq!(f_u64(pkt, "bt.cfg.hi"), 0xFF);
    assert!(pkt.field("bt.cfg.hi").map(|f| f.protocol == "bt").unwrap_or(false));
}

// ---------------------------------------------------------------------------
// Nested blocks
// ---------------------------------------------------------------------------

#[test]
fn ddl_v2_block_nesting() {
    let schema = schema_from(BLOCK_JSON);
    let p = vec![0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
    let cap = capture(eth_udp(40000, 9108, &p), vec![schema.clone()]);
    let pkt = &cap.frames[0];
    assert_eq!(f_u64(pkt, "blk.a"), 0x11);
    assert_eq!(f_u64(pkt, "blk.b"), 0x22);
    // Nested block continues at the block cursor; explicit offsets are relative
    // to the nested block start (position 2), overlapping blk.c's first byte.
    assert_eq!(f_u64(pkt, "blk.c"), 0x4433);
    assert_eq!(f_u64(pkt, "blk.d"), 0x33);
    assert_eq!(f_u64(pkt, "blk.e"), 0x55);
    assert_eq!(f_u64(pkt, "blk.pre"), 0x11);
    assert_eq!(f_bytes(pkt, "blk.rest"), vec![0x66u8, 0x77]);

    // Block fields are validated recursively; earlier nested names are usable.
    schema_from(
        r#"{"name": "p", "fields": [
            {"name": "p.blk", "type": "block", "offset": 0, "fields": [
                {"name": "p.n", "type": "u8"},
                {"name": "p.data", "type": "bytes", "length_from": "p.n"}
            ]},
            {"name": "p.after", "type": "u8", "if": {"field": "p.n", "op": "exists"}}
        ]}"#,
    );
}

#[test]
fn ddl_v2_validate_rejects_bad_blocks() {
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.blk", "type": "block"}]}"#,
        "'block'",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.blk", "type": "block", "fields": [
            {"name": "p.a", "offset": 0, "type": "u8"},
            {"name": "p.b", "offset": 1, "type": "bogus"}
        ]}]}"#,
        "unknown type 'bogus'",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.blk", "type": "block", "fields": [
            {"name": "p.a", "offset": 0, "type": "u8"},
            {"name": "p.b", "offset": 1, "type": "u8", "if": {"field": "p.later", "op": "exists"}},
            {"name": "p.later", "offset": 2, "type": "u8"}
        ]}]}"#,
        "earlier",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "fields": []}]}"#,
        "fields",
    );
}

// ---------------------------------------------------------------------------
// v1 regression
// ---------------------------------------------------------------------------

#[test]
fn ddl_v2_v1_regression_default_offset_and_types() {
    // v1 fields without `offset` still default to 0 (absent keys keep v1
    // semantics), and v1 variable/fixed types decode unchanged.
    let schema = schema_from(
        r#"{
          "name": "v1",
          "match": {"ports": [9200], "proto": "udp"},
          "fields": [
            {"name": "v1.a", "type": "u8"},
            {"name": "v1.b", "type": "u8"},
            {"name": "v1.s", "offset": 1, "size": 2, "type": "ascii"},
            {"name": "v1.crc", "offset": 3, "size": 2, "type": "u16", "endian": "little"}
          ]
        }"#,
    );
    let cap = capture(
        eth_udp(40000, 9200, &[0x42u8, b'o', b'k', 0x34, 0x12]),
        vec![schema],
    );
    let pkt = &cap.frames[0];
    assert_eq!(f_u64(pkt, "v1.a"), 0x42);
    assert_eq!(f_u64(pkt, "v1.b"), 0x42); // both default to offset 0
    assert_eq!(f_str(pkt, "v1.s"), "ok");
    assert_eq!(f_u64(pkt, "v1.crc"), 0x1234);
    assert_eq!(pkt.display("frame.protocols"), Some("eth:ip:udp:v1"));
}

// ---------------------------------------------------------------------------
// field_names recursion
// ---------------------------------------------------------------------------

#[test]
fn ddl_v2_field_names_recursive() {
    let schema = schema_from(
        r#"{
          "name": "fn",
          "fields": [
            {"name": "fn.blk", "type": "block", "fields": [
              {"name": "fn.f", "type": "u8", "offset": 0, "bits": [{"name": "lo", "lsb": 0, "len": 1}]},
              {"name": "fn.sw", "type": "switch", "switch_on": "fn.f", "offset": 0,
               "cases": {
                 "0": {"fields": [{"name": "fn.c0", "type": "u8", "offset": 0}]},
                 "1": {"fields": [{"name": "fn.c1", "type": "u8", "offset": 0}]}
               },
               "default": {"fields": [{"name": "fn.d", "type": "u8", "offset": 0}]}},
              {"name": "fn.en", "type": "u8", "offset": 0, "enum_map": {"0": "zero"}}
            ]},
            {"name": "fn.opts", "type": "tlv_delta", "offset": 0,
             "value_field": "fn.opt.value", "payload_field": "fn.opt.payload"}
          ]
        }"#,
    );
    let names = schema.field_names();
    let expected: Vec<String> = vec![
        "fn",
        "fn.c0",
        "fn.c1",
        "fn.d",
        "fn.en",
        "fn.f",
        "fn.f.lo",
        "fn.opt.payload",
        "fn.opt.value",
        "fn.opts",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(names, expected);
    // Non-emitted block/switch container names are not advertised.
    assert!(!names.contains(&"fn.blk".to_string()));
    assert!(!names.contains(&"fn.sw".to_string()));
}

// ---------------------------------------------------------------------------
// tlv_delta validation
// ---------------------------------------------------------------------------

#[test]
fn ddl_v2_validate_rejects_bad_tlv_delta() {
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.o", "offset": 0, "type": "tlv_delta"}]}"#,
        "value_field",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.o", "offset": 0, "type": "tlv_delta", "value_field": "q.v"}]}"#,
        "value_field",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.o", "offset": 0, "type": "tlv_delta", "value_field": "p.v", "value_type": "u8"}]}"#,
        "value_type",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.o", "offset": 0, "type": "tlv_delta", "value_field": "p.v", "payload_field": "Q.p"}]}"#,
        "payload_field",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.x", "offset": 0, "type": "u8", "value_field": "p.v"}]}"#,
        "tlv_delta",
    );
    assert_invalid(
        r#"{"name": "p", "fields": [{"name": "p.o", "offset": 0, "type": "tlv_delta", "value_field": "p.v", "payload_field": "p.p", "payload_type": "u8"}]}"#,
        "payload_type",
    );
    // Minimal valid tlv_delta schema passes validation.
    schema_from(
        r#"{"name": "p", "fields": [{"name": "p.o", "offset": 0, "type": "tlv_delta", "value_field": "p.v"}]}"#,
    );
}

// ---------------------------------------------------------------------------
// Built-in CoAP schema
// ---------------------------------------------------------------------------

const COAP_JSON: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/coap.json"));
const EXAMPLE_JSON: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/example_ddl_v2.json"));

/// CoAP GET /tmp/temp with options 11 "tmp", 11 "temp", 12 "2", 25 "hi" and
/// payload "hello" (option 25 exercises the delta-13 extension byte).
fn coap_payload(with_payload: bool) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(0x44); // version 1, type CON (0), token length 4
    p.push(0x01); // code GET
    p.extend_from_slice(&0x1234u16.to_be_bytes());
    p.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // token
    p.push(0xB3); // delta 11, length 3 -> option 11 (Uri-Path)
    p.extend_from_slice(b"tmp");
    p.push(0x04); // delta 0, length 4 -> option 11 again
    p.extend_from_slice(b"temp");
    p.push(0x11); // delta 1, length 1 -> option 12 (Content-Format)
    p.push(b'2');
    p.push(0xD2); // delta 13 + ext 0, length 2 -> option 25
    p.push(0x00);
    p.extend_from_slice(b"hi");
    if with_payload {
        p.push(0xFF);
        p.extend_from_slice(b"hello");
    }
    p
}

#[test]
fn coap_schema_file_validates() {
    let schema = schema_from(COAP_JSON);
    assert_eq!(schema.name, "coap");
    assert_eq!(schema.match_rules.ports, vec![5683]);
    assert_eq!(schema.match_rules.proto.as_deref(), Some("udp"));
    let names = schema.field_names();
    for required in [
        "coap.version",
        "coap.type",
        "coap.code",
        "coap.message_id",
        "coap.option.number",
        "coap.option.value",
        "coap.payload",
    ] {
        assert!(names.contains(&required.to_string()), "missing {}", required);
    }
    // Every catalog contract field for coap is backed by the DDL.
    for f in sharkpipe_core::catalog::COAP_FIELDS {
        assert!(
            names.contains(&f.name.to_string()),
            "catalog field {} missing from coap.json",
            f.name
        );
    }
}

#[test]
fn coap_udp_end_to_end_from_bytes_with_options() {
    let schema = schema_from(COAP_JSON);
    let frame = eth_udp(50000, 5683, &coap_payload(true));
    let pcap = pcap_bytes(&[frame]);
    let opts = options_with(vec![schema.clone()]);
    let cap = Capture::from_bytes_with_options("ddl-v2-coap", &pcap, &opts)
        .expect("pcap should parse");
    assert!(
        cap.invariants.ok,
        "invariants failed: {:#?}",
        cap.invariants
            .checks
            .iter()
            .filter(|c| !c.ok)
            .collect::<Vec<_>>()
    );
    let pkt = &cap.frames[0];
    assert!(pkt.has_protocol("coap"));
    assert!(!pkt.has_protocol("data"));
    assert_eq!(pkt.display("frame.protocols"), Some("eth:ip:udp:coap"));

    // Header fields.
    assert_eq!(f_u64(pkt, "coap.version"), 1);
    assert_eq!(f_u64(pkt, "coap.type"), 0);
    assert_eq!(pkt.display("coap.type"), Some("CON"));
    assert_eq!(f_u64(pkt, "coap.code"), 1);
    assert_eq!(f_u64(pkt, "coap.message_id"), 0x1234);
    assert_eq!(f_bytes(pkt, "coap.token"), vec![0xAAu8, 0xBB, 0xCC, 0xDD]);

    // Options: accumulated numbers and string values in wire order.
    let numbers: Vec<u64> = pkt
        .fields("coap.option.number")
        .filter_map(|f| match f.value {
            FieldValue::U64(v) => Some(v),
            _ => None,
        })
        .collect();
    assert_eq!(numbers, vec![11, 11, 12, 25]);
    let values: Vec<String> = pkt
        .fields("coap.option.value")
        .map(|f| f.display.clone())
        .collect();
    assert_eq!(values, vec!["tmp", "temp", "2", "hi"]);

    // Payload after the 0xFF marker.
    assert_eq!(f_str(pkt, "coap.payload"), "hello");

    // Schema fields participate in filtering via compile_with_extra_fields.
    let names = schema.field_names();
    let f = CompiledFilter::compile_with_extra_fields(
        r#"coap.code == 1 && coap.option.number == 25 && coap.payload == "hello""#,
        &names,
    )
    .expect("filter compiles");
    assert!(f.matches(pkt));
    let no = CompiledFilter::compile_with_extra_fields(
        r#"coap.message_id == 99"#,
        &names,
    )
    .expect("filter compiles");
    assert!(!no.matches(pkt));

    // Deterministic output across runs.
    let cap2 = Capture::from_bytes_with_options("ddl-v2-coap", &pcap, &opts)
        .expect("pcap should parse");
    assert_eq!(
        serde_json::to_string(&cap.frames).unwrap(),
        serde_json::to_string(&cap2.frames).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&cap.summary).unwrap(),
        serde_json::to_string(&cap2.summary).unwrap()
    );
}

#[test]
fn coap_no_payload_and_wrong_port() {
    let schema = schema_from(COAP_JSON);

    // No payload marker: options decode, coap.payload is absent.
    let cap = capture(
        eth_udp(50000, 5683, &coap_payload(false)),
        vec![schema.clone()],
    );
    let pkt = &cap.frames[0];
    assert!(pkt.has_protocol("coap"));
    assert_eq!(pkt.fields("coap.option.number").count(), 4);
    assert!(pkt.field("coap.payload").is_none());

    // Different port: schema does not match, frame stays data.
    let cap = capture(
        eth_udp(50000, 9999, &coap_payload(true)),
        vec![schema],
    );
    assert_untouched(&cap.frames[0]);
}

#[test]
fn coap_truncated_payloads_never_panic() {
    let schema = schema_from(COAP_JSON);
    let full = coap_payload(true);
    for n in 0..=full.len() {
        if n == 0 {
            // Empty UDP payload: no data layer at all.
            let cap = capture(eth_udp(50000, 5683, &[]), vec![schema.clone()]);
            assert_eq!(cap.frames[0].top_protocol, "udp");
            continue;
        }
        let frame = eth_udp(50000, 5683, &full[..n]);
        let cap = capture(frame, vec![schema.clone()]);
        // Either decoded as coap (header intact) or left as data — never a
        // panic, always invariants-ok.
        let pkt = &cap.frames[0];
        assert!(
            pkt.has_protocol("coap") || pkt.has_protocol("data"),
            "prefix {} produced unexpected layers",
            n
        );
        if n >= 8 {
            // Four-byte header + four-byte token always decode.
            assert!(pkt.has_protocol("coap"), "prefix {} should decode", n);
            assert_eq!(f_u64(pkt, "coap.version"), 1);
            assert_eq!(f_u64(pkt, "coap.message_id"), 0x1234);
        }
    }
    // Determinism on a mid-option truncation.
    let frame = eth_udp(50000, 5683, &full[..13]);
    let a = capture(frame.clone(), vec![schema.clone()]);
    let b = capture(frame, vec![schema]);
    assert_eq!(
        serde_json::to_string(&a.frames).unwrap(),
        serde_json::to_string(&b.frames).unwrap()
    );
    assert!(a.frames[0].has_protocol("coap"));
}

// ---------------------------------------------------------------------------
// Built-in example schema
// ---------------------------------------------------------------------------

#[test]
fn example_ddl_v2_schema_end_to_end() {
    let schema = schema_from(EXAMPLE_JSON);
    assert_eq!(schema.name, "exddl");

    // kind=1 (request), ack bit set: conditional ack_id + switch case "1".
    let p = vec![0x41u8, 0x01, 0x03, 0x12, 0x34, 0x00, 0xAB, b'a', b'b', b'c'];
    let cap = capture(eth_udp(40000, 9987, &p), vec![schema.clone()]);
    let pkt = &cap.frames[0];
    assert!(pkt.has_protocol("exddl"));
    assert_eq!(f_u64(pkt, "exddl.flags"), 0x41);
    assert_eq!(f_u64(pkt, "exddl.flags.version"), 1);
    assert_eq!(f_u64(pkt, "exddl.flags.ack"), 1);
    assert_eq!(f_u64(pkt, "exddl.kind"), 1);
    assert_eq!(pkt.display("exddl.kind"), Some("request"));
    assert_eq!(f_u64(pkt, "exddl.len"), 3);
    assert_eq!(f_u64(pkt, "exddl.seq"), 0x1234);
    assert_eq!(f_u64(pkt, "exddl.ack_id"), 0xAB);
    assert_eq!(f_str(pkt, "exddl.payload"), "abc");

    // kind=2 (reply), ack bit clear: no ack_id, switch case "2" count_from.
    let p = vec![0x40u8, 0x02, 0x02, 0x12, 0x34, 0x00, 0x00, 0x05, 0x0A, 0x14];
    let cap = capture(eth_udp(40000, 9987, &p), vec![schema.clone()]);
    let pkt = &cap.frames[0];
    assert!(pkt.field("exddl.ack_id").is_none());
    assert_eq!(pkt.display("exddl.kind"), Some("reply"));
    assert_eq!(f_u64(pkt, "exddl.reply_code"), 5);
    let values: Vec<u64> = pkt
        .fields("exddl.values")
        .filter_map(|f| match f.value {
            FieldValue::U64(v) => Some(v),
            _ => None,
        })
        .collect();
    assert_eq!(values, vec![0x0A, 0x14]);

    // kind=3 (unknown): default case decodes length_from bytes.
    let p = vec![0x40u8, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0xDE, 0xAD];
    let cap = capture(eth_udp(40000, 9987, &p), vec![schema]);
    let pkt = &cap.frames[0];
    assert_eq!(f_bytes(pkt, "exddl.raw"), vec![0xDEu8, 0xAD]);
    assert!(pkt.field("exddl.ack_id").is_none());
    assert!(pkt.field("exddl.payload").is_none());
}

// ---------------------------------------------------------------------------
// Cross-cutting: truncation and determinism for DDL v2 syntax
// ---------------------------------------------------------------------------

#[test]
fn ddl_v2_truncation_never_panics_for_new_syntax() {
    let cases: Vec<(&str, u16, Vec<u8>)> = vec![
        (IF_JSON, 9101, vec![1, b'h', b'i', 10, 20, 30, 40, 50]),
        (SWITCH_JSON, 9102, vec![1, 0x00, 0x0A, 0x55]),
        (SWITCH_CURSOR_JSON, 9103, vec![5, 0x2A]),
        (BITS_JSON, 9107, vec![0x12, 0x34, 0x99]),
        (BLOCK_JSON, 9108, vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]),
        (ENUM_JSON, 9106, vec![0x10, 0xFF, 0x01]),
        (EXAMPLE_JSON, 9987, vec![0x41, 0x01, 0x03, 0x12, 0x34, 0x00, 0xAB, b'a', b'b', b'c']),
    ];
    for (json, port, payload) in cases {
        let schema = schema_from(json);
        for n in 0..=payload.len() {
            let frame = eth_udp(40000, port, &payload[..n]);
            let cap = capture(frame, vec![schema.clone()]);
            assert!(cap.invariants.ok);
        }
    }
}

#[test]
fn ddl_v2_deterministic_output() {
    let schema = schema_from(EXAMPLE_JSON);
    let run = || {
        let p = vec![0x41u8, 0x01, 0x03, 0x12, 0x34, 0x00, 0xAB, b'a', b'b', b'c'];
        let cap = capture(eth_udp(40000, 9987, &p), vec![schema.clone()]);
        serde_json::to_string(&cap.frames).unwrap()
    };
    let a = run();
    let b = run();
    assert_eq!(a, b);
    assert!(a.contains("exddl.flags.ack"));
    assert!(a.contains("exddl.payload"));
}
