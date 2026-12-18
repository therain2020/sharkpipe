//! M27 tests: ASN.1 module subset parser + BER named decoder, LDAP stream
//! dissection driven by an embedded ASN.1 module, and SNMPv3 header/USM decode.

use sharkpipe_core::asn1::{Module, TagMode, Type, Value, MAX_DEPTH, MAX_LIST};
use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::dissect::{ldap, snmp, Ctx, DissectorState, PacketBuilder};
use sharkpipe_core::stream::{ByteStream, StreamEvent};
use sharkpipe_core::types::{FieldValue, FrameMeta, Packet, RawFrame, Severity};
use sharkpipe_core::{Capture, CaptureOptions};

// ---------------------------------------------------------------------------
// BER builders
// ---------------------------------------------------------------------------

fn ber_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else if n < 0x100 {
        vec![0x81, n as u8]
    } else {
        vec![0x82, (n >> 8) as u8, n as u8]
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(&ber_len(content.len()));
    v.extend_from_slice(content);
    v
}

fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

fn int_content(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0usize;
    while start < 7 {
        let b = bytes[start];
        let next = bytes[start + 1];
        if (b == 0x00 && (next & 0x80) == 0) || (b == 0xff && (next & 0x80) != 0) {
            start += 1;
        } else {
            break;
        }
    }
    bytes[start..].to_vec()
}

fn ber_int(v: i64) -> Vec<u8> {
    tlv(0x02, &int_content(v))
}

fn ber_octets(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

fn ber_bool(v: bool) -> Vec<u8> {
    tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

fn ber_enum(v: i64) -> Vec<u8> {
    tlv(0x0a, &int_content(v))
}

fn ber_oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = Vec::new();
    let first = arcs[0] * 40 + arcs[1];
    for &arc in std::iter::once(&first).chain(arcs[2..].iter()) {
        let mut tmp = vec![(arc & 0x7f) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            tmp.push(((rest & 0x7f) as u8) | 0x80);
            rest >>= 7;
        }
        tmp.reverse();
        body.extend_from_slice(&tmp);
    }
    tlv(0x06, &body)
}

fn hex_bytes(d: &[u8]) -> String {
    d.iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------------------------------------------------------------------------
// Capture helpers (Ethernet / IPv4 / TCP / UDP)
// ---------------------------------------------------------------------------

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];

const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

fn raw_frame(number: u32, data: Vec<u8>) -> RawFrame {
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

fn eth(src_mac: [u8; 6], dst_mac: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&dst_mac);
    v.extend_from_slice(&src_mac);
    v.extend_from_slice(&0x0800u16.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

#[allow(clippy::too_many_arguments)]
fn eth_tcp(
    from_server: bool,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    payload: &[u8],
) -> Vec<u8> {
    let (smac, dmac, sip, dip) = if from_server {
        (SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP)
    } else {
        (CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP)
    };
    let seg = tcp_v4(sip, dip, sport, dport, seq, ack, PSH | ACK, payload);
    let ip = ipv4(sip, dip, 6, &seg);
    eth(smac, dmac, &ip)
}

fn udp_v4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut seg = Vec::new();
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    seg.extend_from_slice(&[0, 0]);
    seg.extend_from_slice(payload);
    let ck = checksum_v4(src, dst, 17, &seg);
    seg[6..8].copy_from_slice(&ck.to_be_bytes());
    seg
}

fn eth_ipv4_udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp = udp_v4(CLIENT_IP, SERVER_IP, sport, dport, payload);
    let ip = ipv4(CLIENT_IP, SERVER_IP, 17, &udp);
    eth(CLIENT_MAC, SERVER_MAC, &ip)
}

/// Handshake-less TCP connection: plain data frames with explicit seq numbers.
struct Conn {
    cport: u16,
    sport: u16,
    cseq: u32,
    sseq: u32,
    frames: Vec<RawFrame>,
}

impl Conn {
    fn new(cport: u16, sport: u16) -> Self {
        Conn {
            cport,
            sport,
            cseq: 1001,
            sseq: 5001,
            frames: Vec::new(),
        }
    }

    fn c2s(&mut self, payload: &[u8]) {
        let seq = self.cseq;
        self.cseq += payload.len() as u32;
        let n = self.frames.len() as u32 + 1;
        let data = eth_tcp(false, self.cport, self.sport, seq, self.sseq, payload);
        self.frames.push(raw_frame(n, data));
    }

    fn s2c(&mut self, payload: &[u8]) {
        let seq = self.sseq;
        self.sseq += payload.len() as u32;
        let n = self.frames.len() as u32 + 1;
        let data = eth_tcp(true, self.sport, self.cport, seq, self.cseq, payload);
        self.frames.push(raw_frame(n, data));
    }
}

fn to_pcap(frames: &[RawFrame]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes()); // magic (little-endian)
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&1u32.to_le_bytes()); // ethernet
    for f in frames {
        out.extend_from_slice(&(f.ts_sec as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(f.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(f.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&f.data);
    }
    out
}

fn assert_invariants(cap: &Capture) {
    assert!(
        cap.invariants.ok,
        "invariants failed: {:#?}",
        cap.invariants
            .checks
            .iter()
            .filter(|c| !c.ok)
            .collect::<Vec<_>>()
    );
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

fn assert_deterministic(cap1: &Capture, cap2: &Capture) {
    assert_eq!(
        serde_json::to_string(&cap1.frames).unwrap(),
        serde_json::to_string(&cap2.frames).unwrap(),
        "capture output must be deterministic"
    );
}

// ---------------------------------------------------------------------------
// ASN.1 parser tests
// ---------------------------------------------------------------------------

const PARSER_MODULE: &str = r#"
-- Parser coverage module
Demo DEFINITIONS IMPLICIT TAGS ::= BEGIN

IMPORTS Something FROM Elsewhere;

maxInt INTEGER ::= 2147483647
someOid OBJECT IDENTIFIER ::= { 1 3 6 1 }

Tree ::= SEQUENCE {
    id INTEGER (0 .. MAX),
    flag BOOLEAN DEFAULT FALSE,
    name OCTET STRING (SIZE (0..64)) OPTIONAL,
    oid OBJECT IDENTIFIER,
    kind ENUMERATED { a (0), b (1), c (2) },
    nothing NULL,
    blobs SEQUENCE OF OCTET STRING,
    tags SET OF Tagged,
    holder SET { alpha INTEGER, beta BOOLEAN },
    choice CHOICE {
        x [APPLICATION 0] SEQUENCE { n INTEGER },
        y [APPLICATION 1] OCTET STRING,
        z [2] EXPLICIT INTEGER
    },
    ref RefType,
    ctxt [3] OCTET STRING,
    priv [PRIVATE 7] INTEGER
}

Tagged ::= OCTET STRING
RefType ::= Tree

END
"#;

#[test]
fn asn1_parser_covers_constructs() {
    let m = Module::parse(PARSER_MODULE).unwrap();
    assert_eq!(m.tagging(), TagMode::Implicit);
    // Value assignments / IMPORTS are skipped: only type assignments remain.
    assert!(m.lookup("maxInt").is_none());
    assert!(m.lookup("someOid").is_none());
    assert!(m.lookup("Tree").is_some());

    let Type::Sequence(fields) = m.lookup("Tree").unwrap() else {
        panic!("Tree must be a SEQUENCE");
    };
    let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "id", "flag", "name", "oid", "kind", "nothing", "blobs", "tags", "holder", "choice",
            "ref", "ctxt", "priv"
        ]
    );
    assert_eq!(fields[0].ty, Type::Integer);
    assert_eq!(fields[1].ty, Type::Boolean);
    assert!(fields[1].default);
    assert!(!fields[1].optional);
    assert_eq!(fields[2].ty, Type::OctetString);
    assert!(fields[2].optional);
    assert_eq!(fields[3].ty, Type::ObjectIdentifier);
    assert_eq!(fields[4].ty, Type::Enumerated);
    assert_eq!(fields[5].ty, Type::Null);
    assert_eq!(
        fields[6].ty,
        Type::SequenceOf(Box::new(Type::OctetString))
    );
    assert_eq!(
        fields[7].ty,
        Type::SetOf(Box::new(Type::Ref("Tagged".to_string())))
    );
    assert!(matches!(fields[8].ty, Type::Set(_)));
    let Type::Set(set_fields) = &fields[8].ty else {
        panic!("holder must be SET");
    };
    assert_eq!(set_fields.len(), 2);

    let Type::Choice(alts) = &fields[9].ty else {
        panic!("choice must be CHOICE");
    };
    let alt_names: Vec<&str> = alts.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(alt_names, vec!["x", "y", "z"]);
    assert!(matches!(
        alts[0].ty,
        Type::Tagged {
            class: sharkpipe_core::dissect::ber::Class::Application,
            number: 0,
            mode: TagMode::Implicit,
            ..
        }
    ));
    assert!(matches!(
        alts[2].ty,
        Type::Tagged {
            class: sharkpipe_core::dissect::ber::Class::ContextSpecific,
            number: 2,
            mode: TagMode::Explicit,
            ..
        }
    ));
    assert_eq!(fields[10].ty, Type::Ref("RefType".to_string()));
    assert!(matches!(
        fields[11].ty,
        Type::Tagged {
            number: 3,
            mode: TagMode::Implicit,
            ..
        }
    ));
    assert!(matches!(
        fields[12].ty,
        Type::Tagged {
            class: sharkpipe_core::dissect::ber::Class::Private,
            number: 7,
            ..
        }
    ));
}

#[test]
fn asn1_parser_bare_assignments_and_explicit_default() {
    let m = Module::parse(
        r#"
        A ::= [0] INTEGER
        B ::= SEQUENCE { a [APPLICATION 5] IMPLICIT OCTET STRING }
        "#,
    )
    .unwrap();
    assert_eq!(m.tagging(), TagMode::Explicit);
    assert_eq!(
        m.lookup("A"),
        Some(&Type::Tagged {
            class: sharkpipe_core::dissect::ber::Class::ContextSpecific,
            number: 0,
            mode: TagMode::Explicit,
            inner: Box::new(Type::Integer),
        })
    );
    let Type::Sequence(fields) = m.lookup("B").unwrap() else {
        panic!("B must be SEQUENCE");
    };
    assert!(matches!(
        fields[0].ty,
        Type::Tagged {
            class: sharkpipe_core::dissect::ber::Class::Application,
            number: 5,
            mode: TagMode::Implicit,
            ..
        }
    ));
}

#[test]
fn asn1_parser_rejects_malformed_text() {
    let cases: &[&str] = &[
        "A ::= SEQUENCE { a INTEGER",          // unterminated field list
        "A ::= @garbage",                      // unexpected character
        "A ::= lowercase",                     // lowercase type identifier
        "A ::= [APPLICATION nope] INTEGER",    // non-numeric tag
        "A ::= [0 INTEGER",                    // missing closing bracket
        "A ::= SEQUENCE { a INTEGER",          // missing brace
        "A DEFINITIONS IMPLICIT TAGS ::= BEGIN A ::= INTEGER", // missing END
        "A DEFINITIONS IMPLICIT TAGS ::= BEGIN A ::= INTEGER END trailing", // trailing tokens
        "A ::= INTEGER B",                     // dangling identifier
        "A ::= ENUMERATED { a (0), b (1)",     // unterminated enum
        "A ::= {",                             // missing type
    ];
    for c in cases {
        assert!(
            Module::parse(c).is_err(),
            "expected parse error for: {:?}",
            c
        );
    }
    // Well-formed empty module text parses to an empty module.
    let m = Module::parse("-- just a comment\n").unwrap();
    assert!(m.lookup("A").is_none());
}

// ---------------------------------------------------------------------------
// ASN.1 BER named decode tests
// ---------------------------------------------------------------------------

const DECODE_MODULE: &str = r#"
Test DEFINITIONS IMPLICIT TAGS ::= BEGIN
Msg ::= SEQUENCE {
    n INTEGER,
    opt OCTET STRING OPTIONAL,
    def BOOLEAN DEFAULT FALSE,
    sel Choice,
    list SEQUENCE OF INTEGER,
    s SET { a INTEGER, b BOOLEAN },
    e [0] EXPLICIT INTEGER,
    imp [1] OCTET STRING,
    oid OBJECT IDENTIFIER,
    nul NULL
}
Choice ::= CHOICE {
    first [APPLICATION 1] SEQUENCE { x INTEGER },
    second [APPLICATION 2] OCTET STRING
}
END
"#;

fn build_msg(choice: &[u8], include_opt: bool) -> Vec<u8> {
    let mut parts = vec![ber_int(42)];
    if include_opt {
        parts.push(ber_octets(b"optval"));
    }
    parts.push(ber_bool(true));
    parts.push(choice.to_vec());
    parts.push(tlv(
        0x30,
        &concat(&[ber_int(1), ber_int(2), ber_int(3)]),
    ));
    // SET fields in reverse order to exercise order-agnostic SET decoding.
    parts.push(tlv(
        0x31,
        &concat(&[ber_bool(true), ber_int(7)]),
    ));
    parts.push(tlv(0xa0, &ber_int(9))); // [0] EXPLICIT INTEGER
    parts.push(tlv(0x81, b"abc")); // [1] IMPLICIT OCTET STRING
    parts.push(ber_oid(&[1, 3, 6, 1]));
    parts.push(tlv(0x05, &[]));
    tlv(0x30, &concat(&parts))
}

fn find(decoded: &[sharkpipe_core::asn1::Decoded], path: &str) -> Option<Value> {
    decoded
        .iter()
        .find(|d| d.path == path)
        .map(|d| d.value.clone())
}

#[test]
fn asn1_decode_sequence_choice_optional_set_and_tags() {
    let m = Module::parse(DECODE_MODULE).unwrap();
    let ber = build_msg(&tlv(0x42, b"hi"), false); // Choice::second (APPLICATION 2)
    let (decoded, consumed) = m.decode_bytes("Msg", &ber).unwrap();
    assert_eq!(consumed, ber.len());

    assert_eq!(find(&decoded, "Msg.n"), Some(Value::Int(42)));
    assert_eq!(find(&decoded, "Msg.opt"), None);
    assert_eq!(find(&decoded, "Msg.def"), Some(Value::Bool(true)));
    assert_eq!(
        find(&decoded, "Msg.sel"),
        Some(Value::Choice("second".to_string()))
    );
    assert_eq!(find(&decoded, "Msg.sel.second"), Some(Value::Octets(b"hi".to_vec())));
    assert_eq!(find(&decoded, "Msg.s.a"), Some(Value::Int(7)));
    assert_eq!(find(&decoded, "Msg.s.b"), Some(Value::Bool(true)));
    assert_eq!(find(&decoded, "Msg.e"), Some(Value::Int(9)));
    assert_eq!(find(&decoded, "Msg.imp"), Some(Value::Octets(b"abc".to_vec())));
    assert_eq!(find(&decoded, "Msg.oid"), Some(Value::Oid("1.3.6.1".to_string())));
    assert_eq!(find(&decoded, "Msg.nul"), Some(Value::Null));
    let list: Vec<Value> = decoded
        .iter()
        .filter(|d| d.path == "Msg.list")
        .map(|d| d.value.clone())
        .collect();
    assert_eq!(
        list,
        vec![Value::Int(1), Value::Int(2), Value::Int(3)]
    );

    // Optional present + the other CHOICE alternative.
    let ber = build_msg(&tlv(0x61, &ber_int(5)), true);
    let (decoded, _) = m.decode_bytes("Msg", &ber).unwrap();
    assert_eq!(find(&decoded, "Msg.opt"), Some(Value::Octets(b"optval".to_vec())));
    assert_eq!(
        find(&decoded, "Msg.sel"),
        Some(Value::Choice("first".to_string()))
    );
    assert_eq!(find(&decoded, "Msg.sel.first.x"), Some(Value::Int(5)));
}

#[test]
fn asn1_decode_list_cap_and_depth_cap() {
    // SEQUENCE OF with more than MAX_LIST elements is capped.
    let m = Module::parse("L ::= SEQUENCE OF INTEGER").unwrap();
    let elems: Vec<Vec<u8>> = (0..(MAX_LIST + 44)).map(|_| ber_int(1)).collect();
    let ber = tlv(0x30, &concat(&elems));
    let (decoded, _) = m.decode_bytes("L", &ber).unwrap();
    assert_eq!(decoded.len(), MAX_LIST);

    // Recursive CHOICE depth cap.
    let m = Module::parse(
        r#"
        Deep DEFINITIONS EXPLICIT TAGS ::= BEGIN
        Node ::= CHOICE { leaf INTEGER, next [0] Node }
        END
        "#,
    )
    .unwrap();
    let mut shallow = ber_int(1);
    for _ in 0..2 {
        shallow = tlv(0xa0, &shallow);
    }
    let (decoded, _) = m.decode_bytes("Node", &shallow).unwrap();
    assert_eq!(find(&decoded, "Node.next.next"), Some(Value::Choice("leaf".to_string())));
    assert_eq!(find(&decoded, "Node.next.next.leaf"), Some(Value::Int(1)));

    let mut deep_stack = ber_int(1);
    for _ in 0..(MAX_DEPTH * 2 + 4) {
        deep_stack = tlv(0xa0, &deep_stack);
    }
    let res = m.decode_bytes("Node", &deep_stack);
    assert!(res.is_err(), "deep nesting must hit the depth cap");
}

#[test]
fn asn1_decode_malformed_and_truncation_never_panics() {
    let m = Module::parse(DECODE_MODULE).unwrap();
    let ber = build_msg(&tlv(0x42, b"hi"), true);

    // Every prefix either errors or decodes partially — never panics.
    for i in 0..ber.len() {
        let _ = m.decode_bytes("Msg", &ber[..i]);
    }
    assert!(m.decode_bytes("Msg", &[]).is_err());
    // Wrong outer tag.
    assert!(m.decode_bytes("Msg", &[0x04, 0x01, 0x00]).is_err());
    // Unknown schema type / unknown reference.
    assert!(m.decode_bytes("Nope", &ber).is_err());
    let m2 = Module::parse("A ::= SEQUENCE { a INTEGER, b BOOLEAN }").unwrap();
    assert!(m2.decode_bytes("A", &tlv(0x30, &ber_int(1))).is_err());
    let m3 = Module::parse("A ::= Missing").unwrap();
    assert!(m3.decode_bytes("A", &ber_int(1)).is_err());
    // Static reference cycle.
    let m4 = Module::parse("A ::= B\nB ::= A").unwrap();
    assert!(m4.decode_bytes("A", &ber_int(1)).is_err());
    // Recursive CHOICE cycle that can never match a scalar (guarded).
    let m5 = Module::parse("A ::= CHOICE { x A, y INTEGER }").unwrap();
    let _ = m5.decode_bytes("A", &ber_int(1));
}

// ---------------------------------------------------------------------------
// LDAP message builders
// ---------------------------------------------------------------------------

fn ldap_message(msg_id: i64, op: Vec<u8>, controls: Option<Vec<u8>>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(ber_int(msg_id));
    body.extend(op);
    if let Some(c) = controls {
        body.extend(tlv(0xa0, &c));
    }
    tlv(0x30, &body)
}

fn ldap_bind_request(msg_id: i64, version: i64, name: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(ber_int(version));
    body.extend(ber_octets(name.as_bytes()));
    body.extend(tlv(0x80, b"")); // simple [0] authentication
    ldap_message(msg_id, tlv(0x60, &body), None)
}

fn ldap_bind_response(msg_id: i64, code: i64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(ber_enum(code));
    body.extend(ber_octets(b""));
    body.extend(ber_octets(b""));
    ldap_message(msg_id, tlv(0x61, &body), None)
}

fn ldap_search_request(msg_id: i64, base: &str, filter: Vec<u8>, controls: Option<Vec<u8>>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(ber_octets(base.as_bytes()));
    body.extend(ber_enum(2)); // wholeSubtree
    body.extend(ber_enum(0)); // neverDerefAliases
    body.extend(ber_int(0)); // sizeLimit
    body.extend(ber_int(0)); // timeLimit
    body.extend(ber_bool(false)); // typesOnly
    body.extend(filter);
    body.extend(tlv(0x30, &ber_octets(b"cn"))); // attributes
    ldap_message(msg_id, tlv(0x63, &body), controls)
}

fn ldap_search_done(msg_id: i64, code: i64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(ber_enum(code));
    body.extend(ber_octets(b""));
    body.extend(ber_octets(b""));
    ldap_message(msg_id, tlv(0x65, &body), None)
}

fn ldap_unbind(msg_id: i64) -> Vec<u8> {
    ldap_message(msg_id, tlv(0x42, &[]), None)
}

#[test]
fn ldap_end_to_end_capture_pcap_bytes() {
    let bind_req = ldap_bind_request(1, 3, "cn=admin,dc=example,dc=com");
    let bind_resp = ldap_bind_response(1, 0);
    let filter = tlv(0x87, b"objectClass");
    let search_req = ldap_search_request(2, "dc=example,dc=com", filter, None);
    let search_done = ldap_search_done(2, 0);

    let build_frames = || {
        let mut c = Conn::new(41001, 389);
        c.c2s(&bind_req); // frame 1
        c.s2c(&bind_resp); // frame 2
        let split = search_req.len() / 2;
        c.c2s(&search_req[..split]); // frame 3 (partial)
        c.c2s(&search_req[split..]); // frame 4 (completes)
        c.s2c(&search_done); // frame 5
        c.frames
    };

    let frames = build_frames();
    let pcap_bytes = to_pcap(&frames);
    let cap = Capture::from_bytes_with_options("ldap.pcap", &pcap_bytes, &CaptureOptions::default())
        .unwrap();
    assert_invariants(&cap);
    assert_eq!(cap.frames.len(), 5);

    // Frame 1: BindRequest
    let f1 = cap.frame(1).unwrap();
    assert_eq!(u64_field(f1, "ldap.message_id"), 1);
    assert_eq!(str_field(f1, "ldap.protocol_op"), "bindRequest");
    assert_eq!(u64_field(f1, "ldap.version"), 3);
    assert_eq!(str_field(f1, "ldap.name"), "cn=admin,dc=example,dc=com");
    assert!(f1.field("ldap.result_code").is_none());
    assert!(f1.field("frame.protocols").unwrap().display.contains("ldap"));
    assert_eq!(f1.info, "bindRequest messageID=1");
    let ldap_layer = f1.layers.iter().find(|l| l.protocol == "ldap").unwrap();
    assert!(ldap_layer.reassembled);
    assert_eq!(ldap_layer.name, "Lightweight Directory Access Protocol");

    // Frame 2: BindResponse
    let f2 = cap.frame(2).unwrap();
    assert_eq!(u64_field(f2, "ldap.message_id"), 1);
    assert_eq!(str_field(f2, "ldap.protocol_op"), "bindResponse");
    assert_eq!(u64_field(f2, "ldap.result_code"), 0);

    // Frame 3: partial message -> no LDAP layer yet.
    let f3 = cap.frame(3).unwrap();
    assert!(f3.field("ldap.message_id").is_none());

    // Frame 4: SearchRequest completed on this frame.
    let f4 = cap.frame(4).unwrap();
    assert_eq!(u64_field(f4, "ldap.message_id"), 2);
    assert_eq!(str_field(f4, "ldap.protocol_op"), "searchRequest");
    assert_eq!(str_field(f4, "ldap.base_object"), "dc=example,dc=com");

    // Frame 5: SearchResultDone
    let f5 = cap.frame(5).unwrap();
    assert_eq!(u64_field(f5, "ldap.message_id"), 2);
    assert_eq!(str_field(f5, "ldap.protocol_op"), "searchResDone");
    assert_eq!(u64_field(f5, "ldap.result_code"), 0);
    assert_eq!(f5.info, "searchResDone messageID=2 resultCode=0");

    // Filter integration via the catalog.
    assert_eq!(
        cap.filter("ldap.protocol_op == \"bindRequest\"").unwrap(),
        vec![1]
    );
    assert_eq!(
        cap.filter("ldap.protocol_op == \"searchRequest\"").unwrap(),
        vec![4]
    );
    assert_eq!(cap.filter("ldap.result_code == 0").unwrap(), vec![2, 5]);

    // Deterministic output across two identical runs.
    let frames2 = build_frames();
    let pcap2 = to_pcap(&frames2);
    let cap2 =
        Capture::from_bytes_with_options("ldap.pcap", &pcap2, &CaptureOptions::default()).unwrap();
    assert_deterministic(&cap, &cap2);
}

#[test]
fn ldap_complex_filter_controls_and_unbind_via_stream_api() {
    // Filter: (& (objectClass=person) (!(uid=*)))
    let eq = tlv(
        0xa3,
        &concat(&[ber_octets(b"objectClass"), ber_octets(b"person")]),
    );
    let not_present = tlv(0xa2, &tlv(0x87, b"uid"));
    let filter = tlv(0xa0, &concat(&[eq, not_present]));

    // controls: two controls, one with criticality and controlValue.
    let ctrl1 = tlv(
        0x30,
        &concat(&[
            ber_octets(b"1.2.840.113556.1.4.319"),
            ber_bool(false),
            ber_octets(b"value"),
        ]),
    );
    let ctrl2 = tlv(0x30, &ber_octets(b"1.3.6.1.4.1.4203.1.10.2"));
    let controls = concat(&[ctrl1, ctrl2]);

    let search = ldap_search_request(7, "ou=people,dc=example,dc=com", filter, Some(controls));
    let unbind = ldap_unbind(8);

    let mut c2s = ByteStream::new();
    c2s.push(10, &concat(&[search, unbind]));
    let s2c = ByteStream::new();

    let mut events: Vec<StreamEvent> = Vec::new();
    ldap::dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 2);

    let ev0 = &events[0];
    assert_eq!(ev0.frame, 10);
    assert_eq!(ev0.layer.protocol, "ldap");
    assert_eq!(ev0.layer.name, "Lightweight Directory Access Protocol");
    let field = |name: &str| -> Option<&FieldValue> {
        ev0.layer
            .fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| &f.value)
    };
    assert_eq!(field("ldap.message_id"), Some(&FieldValue::U64(7)));
    assert_eq!(
        field("ldap.protocol_op"),
        Some(&FieldValue::Str("searchRequest".to_string()))
    );
    assert_eq!(
        field("ldap.base_object"),
        Some(&FieldValue::Str("ou=people,dc=example,dc=com".to_string()))
    );
    assert!(ev0.layer.expert.is_empty());

    let ev1 = &events[1];
    assert_eq!(
        field_of(ev1, "ldap.message_id"),
        Some(FieldValue::U64(8))
    );
    assert_eq!(
        field_of(ev1, "ldap.protocol_op"),
        Some(FieldValue::Str("unbindRequest".to_string()))
    );
    assert!(ev1.layer.expert.is_empty());
}

fn field_of(ev: &StreamEvent, name: &str) -> Option<FieldValue> {
    ev.layer
        .fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.value.clone())
}

#[test]
fn ldap_malformed_stream_emits_note_and_stops_without_panic() {
    // Valid BindRequest followed by a truncated BER SEQUENCE.
    let mut bytes = ldap_bind_request(1, 3, "");
    bytes.extend_from_slice(&[0x30, 0x05, 0x02, 0x01]);
    let mut c2s = ByteStream::new();
    c2s.push(4, &bytes);
    let s2c = ByteStream::new();
    let mut events = Vec::new();
    ldap::dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].frame, 4);
    assert_eq!(
        field_of(&events[0], "ldap.protocol_op"),
        Some(FieldValue::Str("bindRequest".to_string()))
    );
    assert_eq!(events[1].frame, 4);
    assert!(events[1].layer.fields.is_empty());
    assert!(events[1]
        .layer
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("LDAP")));

    // Not a SEQUENCE at all.
    let mut s = ByteStream::new();
    s.push(9, &[0x04, 0x03, b'a', b'b', b'c']);
    let mut events = Vec::new();
    ldap::dissect_stream(&s, &ByteStream::new(), &mut events);
    assert_eq!(events.len(), 1);
    assert!(events[0]
        .layer
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note));

    // Valid BER SEQUENCE that does not match the LDAPMessage schema.
    let bogus = tlv(0x30, &concat(&[ber_int(1), ber_int(5)]));
    let mut s = ByteStream::new();
    s.push(11, &bogus);
    let mut events = Vec::new();
    ldap::dissect_stream(&s, &ByteStream::new(), &mut events);
    assert_eq!(events.len(), 1);
    assert!(events[0]
        .layer
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("ASN.1")));

    // Every prefix of a valid message must not panic.
    let valid = ldap_search_request(5, "dc=x", tlv(0x87, b"cn"), None);
    for i in 0..=valid.len() {
        let mut s = ByteStream::new();
        if i > 0 {
            s.push(1, &valid[..i]);
        }
        let mut events = Vec::new();
        ldap::dissect_stream(&s, &ByteStream::new(), &mut events);
        assert!(events.len() <= 1);
    }
}

// ---------------------------------------------------------------------------
// SNMPv3 tests
// ---------------------------------------------------------------------------

fn run_dissect<F>(payload: &[u8], off: usize, call: F) -> Packet
where
    F: FnOnce(&mut Ctx, &[u8], usize, &mut PacketBuilder),
{
    let meta = FrameMeta {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        captured_len: payload.len() as u32,
        original_len: payload.len() as u32,
        link_type: 1,
        interface_id: 0,
    };
    let mut state = DissectorState::default();
    let mut b = PacketBuilder::new();
    let mut ctx = Ctx {
        frame_number: 1,
        frame_len: payload.len(),
        ts: 0.0,
        state: &mut state,
    };
    call(&mut ctx, payload, off, &mut b);
    b.finish(meta)
}

#[allow(clippy::too_many_arguments)]
fn snmpv3_message(
    msg_id: i64,
    max_size: i64,
    flags: u8,
    sec_model: i64,
    engine_id: &[u8],
    boots: i64,
    time: i64,
    user: &[u8],
    auth_params: &[u8],
    priv_params: &[u8],
    pdu_field: Vec<u8>,
) -> Vec<u8> {
    let usm = tlv(
        0x30,
        &concat(&[
            ber_octets(engine_id),
            ber_int(boots),
            ber_int(time),
            ber_octets(user),
            ber_octets(auth_params),
            ber_octets(priv_params),
        ]),
    );
    let header = tlv(
        0x30,
        &concat(&[
            ber_int(msg_id),
            ber_int(max_size),
            ber_octets(&[flags]),
            ber_int(sec_model),
        ]),
    );
    let body = concat(&[ber_int(3), header, ber_octets(&usm), pdu_field]);
    tlv(0x30, &body)
}

fn assert_single_layer_covers(pkt: &Packet, off: usize, end: usize) {
    assert!(!pkt.layers.is_empty() || end == off, "no layers emitted");
    for l in &pkt.layers {
        assert_eq!(l.start, off, "layer {} start", l.protocol);
        assert_eq!(l.end, end, "layer {} end", l.protocol);
    }
}

#[test]
fn snmpv3_usm_fields_plaintext() {
    let auth: Vec<u8> = (0u8..12).collect();
    // ScopedPDU plaintext placeholder: SEQUENCE { OCTET STRING "x" }
    let scoped = tlv(0x30, &ber_octets(b"x"));
    let payload = snmpv3_message(
        0x1234,
        65507,
        0x04, // reportable
        3,    // USM
        &[0x80, 0x00, 0x1f, 0x88],
        10,
        1234,
        b"usr-md5",
        &auth,
        b"",
        scoped,
    );
    let pkt = run_dissect(&payload, 0, snmp::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert_eq!(u64_field(&pkt, "snmp.version"), 3);
    assert_eq!(u64_field(&pkt, "snmp.msg_id"), 0x1234);
    assert_eq!(u64_field(&pkt, "snmp.msg_max_size"), 65507);
    assert_eq!(u64_field(&pkt, "snmp.msg_flags"), 4);
    assert_eq!(u64_field(&pkt, "snmp.msg_security_model"), 3);
    assert_eq!(str_field(&pkt, "snmp.msg_user_name"), "usr-md5");
    assert_eq!(str_field(&pkt, "snmp.msg_auth_params"), hex_bytes(&auth));
    assert_eq!(str_field(&pkt, "snmp.msg_priv_params"), "");
    assert!(
        !pkt.expert
            .iter()
            .any(|e| e.message.contains("encrypted PDU")),
        "plaintext message must not carry the encryption note"
    );
    assert_eq!(pkt.info, "SNMPv3 msgID=4660 user=usr-md5");
}

#[test]
fn snmpv3_encrypted_pdu_note_keeps_header_fields() {
    let priv_bytes: Vec<u8> = vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
    // encryptedPDU is an OCTET STRING.
    let encrypted = ber_octets(&[0xaa; 16]);
    let payload = snmpv3_message(
        77,
        65507,
        0x03, // auth | priv
        3,
        &[0x80, 0x00, 0x1f, 0x88],
        5,
        42,
        b"sec-user",
        &[0x11; 12],
        &priv_bytes,
        encrypted,
    );
    let pkt = run_dissect(&payload, 0, snmp::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert_eq!(u64_field(&pkt, "snmp.msg_id"), 77);
    assert_eq!(u64_field(&pkt, "snmp.msg_flags"), 3);
    assert_eq!(str_field(&pkt, "snmp.msg_user_name"), "sec-user");
    assert_eq!(str_field(&pkt, "snmp.msg_auth_params"), hex_bytes(&[0x11; 12]));
    assert_eq!(
        str_field(&pkt, "snmp.msg_priv_params"),
        hex_bytes(&priv_bytes)
    );
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message == "SNMPv3 encrypted PDU not decoded"));
}

#[test]
fn snmpv3_malformed_header_or_security_params_notes_without_panic() {
    // Header slot is not a SEQUENCE.
    let payload = tlv(
        0x30,
        &concat(&[ber_int(3), ber_octets(b"bad"), ber_octets(b"x"), ber_octets(b"y")]),
    );
    let pkt = run_dissect(&payload, 0, snmp::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert_eq!(u64_field(&pkt, "snmp.version"), 3);
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("SNMPv3")));

    // Security parameters OCTET STRING that is not a valid USM SEQUENCE.
    let header = tlv(
        0x30,
        &concat(&[ber_int(1), ber_int(65507), ber_octets(&[0]), ber_int(3)]),
    );
    let payload = tlv(
        0x30,
        &concat(&[
            ber_int(3),
            header.clone(),
            ber_octets(&[0x04, 0x01]), // truncated inner TLV
            ber_octets(b""),
        ]),
    );
    let pkt = run_dissect(&payload, 0, snmp::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert_eq!(u64_field(&pkt, "snmp.msg_id"), 1);
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("malformed")));

    // Truncated USM SEQUENCE (fewer than the USM fields).
    let short_usm = tlv(0x30, &concat(&[ber_octets(b"eng"), ber_int(0)]));
    let payload = tlv(
        0x30,
        &concat(&[
            ber_int(3),
            header.clone(),
            ber_octets(&short_usm),
            ber_octets(b""),
        ]),
    );
    let pkt = run_dissect(&payload, 0, snmp::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("malformed")));
}

#[test]
fn snmpv3_over_udp_161_capture() {
    let payload = snmpv3_message(
        501,
        65507,
        0x04,
        3,
        &[0x80, 0x00, 0x1f, 0x88],
        1,
        2,
        b"agent",
        &[],
        &[],
        tlv(0x30, &ber_octets(b"pdu")),
    );
    let frame = eth_ipv4_udp(50000, 161, &payload);
    let cap = Capture::from_raw("snmpv3".into(), vec![raw_frame(1, frame)]);
    assert_invariants(&cap);
    let p = cap.frame(1).unwrap();
    assert_eq!(u64_field(p, "snmp.version"), 3);
    assert_eq!(u64_field(p, "snmp.msg_id"), 501);
    assert_eq!(u64_field(p, "snmp.msg_max_size"), 65507);
    assert_eq!(u64_field(p, "snmp.msg_flags"), 4);
    assert_eq!(u64_field(p, "snmp.msg_security_model"), 3);
    assert_eq!(str_field(p, "snmp.msg_user_name"), "agent");
    assert_eq!(
        p.field("frame.protocols").unwrap().display,
        "eth:ip:udp:snmp"
    );
    assert_eq!(cap.filter("snmp.msg_id == 501").unwrap(), vec![1]);
}

// Keep the raw builder helper referenced even if unused in some configurations.
#[test]
fn ber_int_helper_roundtrip() {
    assert_eq!(ber_int(0), vec![0x02, 0x01, 0x00]);
    assert_eq!(ber_int(127), vec![0x02, 0x01, 0x7f]);
    assert_eq!(ber_int(128), vec![0x02, 0x02, 0x00, 0x80]);
    assert_eq!(ber_int(-1), vec![0x02, 0x01, 0xff]);
}
