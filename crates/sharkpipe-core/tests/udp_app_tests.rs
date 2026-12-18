//! UDP application dissector tests (M12b): SNMP (BER), RADIUS, WireGuard,
//! DTLS (ClientHello SNI/ALPN/JA3 + record layer) and the shared ASN.1 BER
//! decoder surface.

use md5::{Digest, Md5};
use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::dissect::{
    ber, dtls, radius, snmp, wireguard, Ctx, DissectorState, PacketBuilder,
};
use sharkpipe_core::types::{FieldValue, FrameMeta, Packet, RawFrame, Severity};
use sharkpipe_core::Capture;

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];

// ---------------- frame helpers ----------------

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

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut v = vec![0u8; 20];
    v[0] = 0x45;
    v[2..4].copy_from_slice(&total_len.to_be_bytes());
    v[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    v[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    v[8] = 64;
    v[9] = proto;
    v[12..16].copy_from_slice(&src);
    v[16..20].copy_from_slice(&dst);
    let ck = internet_checksum(&v);
    v[10..12].copy_from_slice(&ck.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn eth_ipv4_udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp = udp_v4(CLIENT_IP, SERVER_IP, sport, dport, payload);
    let ip = ipv4(CLIENT_IP, SERVER_IP, 17, &udp);
    let mut v = Vec::new();
    v.extend_from_slice(&SERVER_MAC);
    v.extend_from_slice(&CLIENT_MAC);
    v.extend_from_slice(&0x0800u16.to_be_bytes());
    v.extend_from_slice(&ip);
    v
}

fn run_capture(frames: Vec<Vec<u8>>) -> Capture {
    let raws: Vec<RawFrame> = frames
        .into_iter()
        .enumerate()
        .map(|(i, f)| raw_frame(i as u32 + 1, f))
        .collect();
    let cap = Capture::from_raw("test".into(), raws);
    assert!(
        cap.invariants.ok,
        "invariant report failed: {:#?}",
        cap.invariants
            .checks
            .iter()
            .filter(|c| !c.ok)
            .collect::<Vec<_>>()
    );
    cap
}

fn make_meta(frame_len: usize) -> FrameMeta {
    FrameMeta {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        captured_len: frame_len as u32,
        original_len: frame_len as u32,
        link_type: 1,
        interface_id: 0,
    }
}

fn run_dissect<F>(payload: &[u8], off: usize, call: F) -> Packet
where
    F: FnOnce(&mut Ctx, &[u8], usize, &mut PacketBuilder),
{
    let mut state = DissectorState::default();
    let mut b = PacketBuilder::new();
    let mut ctx = Ctx {
        frame_number: 1,
        frame_len: payload.len(),
        ts: 0.0,
        state: &mut state,
    };
    call(&mut ctx, payload, off, &mut b);
    b.finish(make_meta(payload.len()))
}

fn assert_single_layer_covers(pkt: &Packet, off: usize, end: usize) {
    assert!(!pkt.layers.is_empty() || end == off, "no layers emitted");
    for l in &pkt.layers {
        assert_eq!(l.start, off, "layer {} start", l.protocol);
        assert_eq!(l.end, end, "layer {} end", l.protocol);
    }
}

fn is_lower_hex32(s: &str) -> bool {
    s.len() == 32 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

fn md5_hex(s: &str) -> String {
    let d = Md5::digest(s.as_bytes());
    d.iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------------- ASN.1 BER helpers for building test payloads ----------------

fn ber_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else if n < 0x100 {
        vec![0x81, n as u8]
    } else {
        vec![0x82, (n >> 8) as u8, n as u8]
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(&ber_len(value.len()));
    v.extend_from_slice(value);
    v
}

fn ber_int(v: i64) -> Vec<u8> {
    let bytes: Vec<u8> = if v == 0 {
        vec![0]
    } else if v > 0 {
        let b = v.to_be_bytes();
        let mut s: &[u8] = &b;
        while s.len() > 1 && s[0] == 0 && (s[1] & 0x80) == 0 {
            s = &s[1..];
        }
        s.to_vec()
    } else {
        let b = v.to_be_bytes();
        let mut s: &[u8] = &b;
        while s.len() > 1 && s[0] == 0xff && (s[1] & 0x80) != 0 {
            s = &s[1..];
        }
        s.to_vec()
    };
    tlv(0x02, &bytes)
}

fn ber_oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push((arcs[0] * 40 + arcs[1]) as u8);
    for &a in &arcs[2..] {
        let mut tmp = vec![(a & 0x7f) as u8];
        let mut x = a >> 7;
        while x > 0 {
            tmp.push(((x & 0x7f) as u8) | 0x80);
            x >>= 7;
        }
        tmp.reverse();
        body.extend_from_slice(&tmp);
    }
    tlv(0x06, &body)
}

// ---------------- BER module smoke tests via public API ----------------

#[test]
fn ber_public_api_tlv_forms() {
    // High tag number + long-form length.
    let mut buf = vec![0x3f, 0x81, 0x49, 0x81, 0x02];
    buf.extend_from_slice(&[0xab, 0xcd]);
    let t = ber::parse_tlv(&buf).unwrap();
    assert_eq!(t.tag.number, 201);
    assert_eq!(t.value, &[0xab, 0xcd]);

    // OID + INTEGER helpers.
    let oid_tlv = ber_oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]);
    let t = ber::parse_tlv(&oid_tlv).unwrap();
    assert_eq!(t.as_oid().as_deref(), Some("1.3.6.1.2.1.1.1.0"));
    let int_tlv = ber_int(1_000_000);
    let t = ber::parse_tlv(&int_tlv).unwrap();
    assert_eq!(t.as_integer(), Some(1_000_000));
    assert_eq!(t.as_unsigned(), Some(1_000_000));
}

// ---------------- SNMP ----------------

fn snmp_varbind(oid: &[u64], value: &[u8]) -> Vec<u8> {
    let mut vb = Vec::new();
    vb.extend_from_slice(&ber_oid(oid));
    vb.extend_from_slice(value);
    tlv(0x30, &vb)
}

fn snmp_message(version: i64, community: &[u8], pdu: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&ber_int(version));
    msg.extend_from_slice(&tlv(0x04, community));
    msg.extend_from_slice(pdu);
    tlv(0x30, &msg)
}

fn snmp_pdu(tag: u8, request_id: i64, error_status: i64, error_index: i64, vbs: &[Vec<u8>]) -> Vec<u8> {
    let mut list_body = Vec::new();
    for vb in vbs {
        list_body.extend_from_slice(vb);
    }
    let mut pdu_body = Vec::new();
    pdu_body.extend_from_slice(&ber_int(request_id));
    pdu_body.extend_from_slice(&ber_int(error_status));
    pdu_body.extend_from_slice(&ber_int(error_index));
    pdu_body.extend_from_slice(&tlv(0x30, &list_body));
    tlv(tag, &pdu_body)
}

fn snmp_get_request() -> Vec<u8> {
    let vb = snmp_varbind(&[1, 3, 6, 1, 2, 1, 1, 1, 0], &tlv(0x05, &[]));
    let pdu = snmp_pdu(0xa0, 42, 0, 0, &[vb]);
    snmp_message(1, b"public", &pdu)
}

fn snmp_get_response() -> Vec<u8> {
    // OCTET STRING (text)
    let vb1 = snmp_varbind(
        &[1, 3, 6, 1, 2, 1, 1, 1, 0],
        &tlv(0x04, b"sharkpipe-agent"),
    );
    // TimeTicks (application tag 0x43) = 123456 = 0x01e240
    let vb2 = snmp_varbind(&[1, 3, 6, 1, 2, 1, 1, 3, 0], &tlv(0x43, &[0x01, 0xe2, 0x40]));
    // IpAddress (application tag 0x40)
    let vb3 = snmp_varbind(&[1, 3, 6, 1, 2, 1, 4, 20, 1, 1], &tlv(0x40, &[192, 168, 1, 10]));
    // Counter32 (0x41) with BER leading zero for 0xffffffff
    let vb4 = snmp_varbind(
        &[1, 3, 6, 1, 2, 1, 2, 2, 1, 10],
        &tlv(0x41, &[0x00, 0xff, 0xff, 0xff, 0xff]),
    );
    // INTEGER (negative)
    let vb5 = snmp_varbind(&[1, 3, 6, 1, 4, 1, 9999, 1], &ber_int(-5));
    // NULL
    let vb6 = snmp_varbind(&[1, 3, 6, 1, 4, 1, 9999, 2], &tlv(0x05, &[]));
    let pdu = snmp_pdu(0xa2, 7, 0, 0, &[vb1, vb2, vb3, vb4, vb5, vb6]);
    snmp_message(1, b"public", &pdu)
}

#[test]
fn snmp_get_request_ber_fields() {
    let payload = snmp_get_request();
    let pkt = run_dissect(&payload, 0, snmp::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert!(pkt.has_protocol("snmp"));
    assert_eq!(pkt.field("snmp.version").unwrap().value, FieldValue::U64(1));
    assert_eq!(pkt.display("snmp.community"), Some("public"));
    assert_eq!(pkt.field("snmp.pdu_type").unwrap().value, FieldValue::U64(0xa0));
    assert_eq!(pkt.display("snmp.pdu_type"), Some("GetRequest"));
    assert_eq!(pkt.field("snmp.request_id").unwrap().value, FieldValue::U64(42));
    assert_eq!(pkt.field("snmp.error_status").unwrap().value, FieldValue::U64(0));
    assert_eq!(pkt.field("snmp.error_index").unwrap().value, FieldValue::U64(0));
    assert_eq!(pkt.display("snmp.name"), Some("1.3.6.1.2.1.1.1.0"));
    assert_eq!(pkt.display("snmp.value"), Some("NULL"));
    assert_eq!(pkt.info, "SNMPv2c GetRequest request-id=42");
}

#[test]
fn snmp_get_response_multiple_varbinds_and_value_types() {
    let payload = snmp_get_response();
    let pkt = run_dissect(&payload, 0, snmp::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert_eq!(pkt.field("snmp.pdu_type").unwrap().value, FieldValue::U64(0xa2));
    assert_eq!(pkt.display("snmp.pdu_type"), Some("GetResponse"));
    assert_eq!(pkt.field("snmp.request_id").unwrap().value, FieldValue::U64(7));

    let names: Vec<&str> = pkt.fields("snmp.name").map(|f| f.display.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "1.3.6.1.2.1.1.1.0",
            "1.3.6.1.2.1.1.3.0",
            "1.3.6.1.2.1.4.20.1.1",
            "1.3.6.1.2.1.2.2.1.10",
            "1.3.6.1.4.1.9999.1",
            "1.3.6.1.4.1.9999.2",
        ]
    );
    let values: Vec<&str> = pkt.fields("snmp.value").map(|f| f.display.as_str()).collect();
    assert_eq!(
        values,
        vec![
            "sharkpipe-agent",
            "123456",
            "192.168.1.10",
            "4294967295",
            "-5",
            "NULL",
        ]
    );
    assert_eq!(pkt.info, "SNMPv2c GetResponse request-id=7");
}

#[test]
fn snmp_v1_trap_has_no_request_id() {
    let mut pdu_body = Vec::new();
    pdu_body.extend_from_slice(&ber_oid(&[1, 3, 6, 1, 4, 1, 8072])); // enterprise
    pdu_body.extend_from_slice(&tlv(0x40, &[10, 1, 2, 3])); // agent-addr
    pdu_body.extend_from_slice(&ber_int(6)); // generic-trap = enterpriseSpecific
    pdu_body.extend_from_slice(&ber_int(3)); // specific-trap
    pdu_body.extend_from_slice(&tlv(0x43, &[0x00, 0x00, 0x00, 0x64])); // time-stamp
    let vb = snmp_varbind(
        &[1, 3, 6, 1, 2, 1, 1, 1, 0],
        &tlv(0x04, b"trap-if"),
    );
    pdu_body.extend_from_slice(&tlv(0x30, &vb));
    let pdu = tlv(0xa4, &pdu_body);
    let payload = snmp_message(0, b"private", &pdu);

    let pkt = run_dissect(&payload, 0, snmp::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert_eq!(pkt.field("snmp.version").unwrap().value, FieldValue::U64(0));
    assert_eq!(pkt.display("snmp.community"), Some("private"));
    assert_eq!(pkt.field("snmp.pdu_type").unwrap().value, FieldValue::U64(0xa4));
    assert_eq!(pkt.display("snmp.pdu_type"), Some("Trap-V1"));
    assert!(pkt.field("snmp.request_id").is_none());
    assert_eq!(pkt.display("snmp.name"), Some("1.3.6.1.2.1.1.1.0"));
    assert_eq!(pkt.display("snmp.value"), Some("trap-if"));
    assert_eq!(pkt.info, "SNMPv1 Trap-V1");
}

#[test]
fn snmp_malformed_falls_back_to_data() {
    // Truncated outer SEQUENCE.
    let payload = [0x30, 0x05, 0x02, 0x01];
    let pkt = run_dissect(&payload, 0, snmp::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert!(pkt.has_protocol("data"));
    assert!(!pkt.has_protocol("snmp"));
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("SNMP")));

    // Not a SEQUENCE.
    let payload = [0x04, 0x03, b'a', b'b', b'c'];
    let pkt = run_dissect(&payload, 0, snmp::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert!(pkt.has_protocol("data"));

    // Empty / single byte.
    for p in [&[][..], &[0x30][..], &[0x30, 0x80][..]] {
        let pkt = run_dissect(p, 0, snmp::dissect);
        assert_single_layer_covers(&pkt, 0, p.len());
        if !p.is_empty() {
            assert!(pkt.has_protocol("data"));
        }
    }

    // Valid envelope but garbage PDU tag (not context-specific).
    let pdu = tlv(0x30, &ber_int(1));
    let payload = snmp_message(1, b"public", &pdu);
    let pkt = run_dissect(&payload, 0, snmp::dissect);
    assert!(pkt.has_protocol("data"));
}

#[test]
fn snmp_over_udp_port_161_capture() {
    let req = snmp_get_request();
    let resp = snmp_get_response();
    let f1 = eth_ipv4_udp(50000, 161, &req);
    // Response direction: server -> client (build with swapped roles by hand).
    let udp_resp = udp_v4(SERVER_IP, CLIENT_IP, 161, 50000, &resp);
    let ip_resp = ipv4(SERVER_IP, CLIENT_IP, 17, &udp_resp);
    let mut f2 = Vec::new();
    f2.extend_from_slice(&CLIENT_MAC);
    f2.extend_from_slice(&SERVER_MAC);
    f2.extend_from_slice(&0x0800u16.to_be_bytes());
    f2.extend_from_slice(&ip_resp);
    let cap = run_capture(vec![f1, f2]);
    assert_eq!(cap.frames.len(), 2);
    assert_eq!(cap.frames[0].field("snmp.pdu_type").unwrap().value, FieldValue::U64(0xa0));
    assert_eq!(cap.frames[1].field("snmp.pdu_type").unwrap().value, FieldValue::U64(0xa2));
    assert_eq!(cap.frames[1].fields("snmp.name").count(), 6);
    // Layers tile: eth:ip:udp:snmp
    assert_eq!(
        cap.frames[0].field("frame.protocols").unwrap().display,
        "eth:ip:udp:snmp"
    );
}

// ---------------- RADIUS ----------------

fn radius_avp(t: u8, v: &[u8]) -> Vec<u8> {
    let mut a = vec![t, (v.len() + 2) as u8];
    a.extend_from_slice(v);
    a
}

fn radius_packet(code: u8, id: u8, auth: [u8; 16], avps: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for a in avps {
        body.extend_from_slice(a);
    }
    let length = (20 + body.len()) as u16;
    let mut p = Vec::new();
    p.push(code);
    p.push(id);
    p.extend_from_slice(&length.to_be_bytes());
    p.extend_from_slice(&auth);
    p.extend_from_slice(&body);
    p
}

fn radius_access_request() -> Vec<u8> {
    let auth: [u8; 16] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10,
    ];
    let avps = vec![
        radius_avp(1, b"alice"),
        radius_avp(4, &[192, 168, 1, 1]),
        radius_avp(30, b"00-11-22-33-44-55:ssid"),
        radius_avp(31, b"aa-bb-cc-dd-ee-ff"),
    ];
    radius_packet(1, 0x07, auth, &avps)
}

#[test]
fn radius_access_request_fields() {
    let payload = radius_access_request();
    let pkt = run_dissect(&payload, 0, radius::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert!(pkt.has_protocol("radius"));
    assert_eq!(pkt.field("radius.code").unwrap().value, FieldValue::U64(1));
    assert_eq!(pkt.display("radius.code"), Some("Access-Request"));
    assert_eq!(pkt.field("radius.id").unwrap().value, FieldValue::U64(7));
    assert_eq!(
        pkt.field("radius.length").unwrap().value,
        FieldValue::U64(payload.len() as u64)
    );
    assert_eq!(
        pkt.display("radius.authenticator"),
        Some("0102030405060708090a0b0c0d0e0f10")
    );
    assert_eq!(pkt.display("radius.user_name"), Some("alice"));
    assert_eq!(pkt.display("radius.nas_ip_address"), Some("192.168.1.1"));
    assert_eq!(
        pkt.display("radius.called_station_id"),
        Some("00-11-22-33-44-55:ssid")
    );
    assert_eq!(
        pkt.display("radius.calling_station_id"),
        Some("aa-bb-cc-dd-ee-ff")
    );
    let types: Vec<u64> = pkt
        .fields("radius.avp.type")
        .map(|f| match f.value {
            FieldValue::U64(v) => v,
            _ => panic!("bad avp type value"),
        })
        .collect();
    assert_eq!(types, vec![1, 4, 30, 31]);
    let values: Vec<&str> = pkt
        .fields("radius.avp.value")
        .map(|f| f.display.as_str())
        .collect();
    assert_eq!(
        values,
        vec![
            "alice",
            "192.168.1.1",
            "00-11-22-33-44-55:ssid",
            "aa-bb-cc-dd-ee-ff"
        ]
    );
    assert_eq!(pkt.info, "Access-Request id=7");
}

#[test]
fn radius_avp_binary_value_is_hex() {
    let auth = [0u8; 16];
    let avps = vec![radius_avp(5, &[0x00, 0x00, 0x00, 0x0a])]; // NAS-Port binary
    let payload = radius_packet(4, 2, auth, &avps); // Accounting-Request
    let pkt = run_dissect(&payload, 0, radius::dissect);
    assert_eq!(pkt.display("radius.code"), Some("Accounting-Request"));
    assert_eq!(pkt.display("radius.avp.value"), Some("0x0000000a"));
    assert_eq!(pkt.field("radius.id").unwrap().value, FieldValue::U64(2));
}

#[test]
fn radius_malformed_and_truncation() {
    // Too short for header.
    let pkt = run_dissect(&vec![1u8; 19], 0, radius::dissect);
    assert_single_layer_covers(&pkt, 0, 19);
    assert!(pkt.has_protocol("data"));
    assert!(pkt.expert.iter().any(|e| e.message.contains("RADIUS")));

    // Length field < 20.
    let payload = [1u8, 2, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let pkt = run_dissect(&payload, 0, radius::dissect);
    assert_single_layer_covers(&pkt, 0, 20);
    assert!(pkt.has_protocol("data"));
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.message.contains("smaller than header")));

    // Length exceeds payload (truncated packet): layer still emitted with a Note.
    let mut full = radius_access_request();
    full.truncate(full.len() - 2);
    let pkt = run_dissect(&full, 0, radius::dissect);
    assert_single_layer_covers(&pkt, 0, full.len());
    assert!(pkt.has_protocol("radius"));
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.message.contains("exceeds payload")));

    // AVP length < 2 stops parsing with a Note but keeps prior fields.
    let auth = [0u8; 16];
    let mut p = radius_packet(1, 1, auth, &[radius_avp(1, b"bob")]);
    // Append a bogus AVP [type=2, len=0] and fix declared length.
    p.extend_from_slice(&[2, 0]);
    let new_len = p.len() as u16;
    p[2..4].copy_from_slice(&new_len.to_be_bytes());
    let pkt = run_dissect(&p, 0, radius::dissect);
    assert_single_layer_covers(&pkt, 0, p.len());
    assert_eq!(pkt.display("radius.user_name"), Some("bob"));
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.message.contains("invalid length")));
}

#[test]
fn radius_over_udp_ports_1812_1813() {
    let auth_req = radius_access_request();
    let f1 = eth_ipv4_udp(40001, 1812, &auth_req);
    // Accounting-Request on 1813
    let acct = radius_packet(4, 9, [0xab; 16], &[radius_avp(1, b"bob")]);
    let f2 = eth_ipv4_udp(40002, 1813, &acct);
    let cap = run_capture(vec![f1, f2]);
    assert_eq!(
        cap.frames[0].field("frame.protocols").unwrap().display,
        "eth:ip:udp:radius"
    );
    assert_eq!(
        cap.frames[0].field("radius.code").unwrap().value,
        FieldValue::U64(1)
    );
    assert_eq!(cap.frames[1].display("radius.code"), Some("Accounting-Request"));
    assert_eq!(cap.frames[1].display("radius.user_name"), Some("bob"));
    let expected_auth = "ab".repeat(16);
    assert_eq!(
        cap.frames[1].display("radius.authenticator"),
        Some(expected_auth.as_str())
    );
}

// ---------------- WireGuard ----------------

fn wg_init(sender: u32) -> Vec<u8> {
    let mut p = vec![0u8; 148];
    p[0..4].copy_from_slice(&1u32.to_le_bytes());
    p[4..8].copy_from_slice(&sender.to_le_bytes());
    for (i, b) in p.iter_mut().enumerate().skip(8) {
        *b = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    p
}

fn wg_response(sender: u32, receiver: u32) -> Vec<u8> {
    let mut p = vec![0u8; 92];
    p[0..4].copy_from_slice(&2u32.to_le_bytes());
    p[4..8].copy_from_slice(&sender.to_le_bytes());
    p[8..12].copy_from_slice(&receiver.to_le_bytes());
    p
}

fn wg_cookie(receiver: u32) -> Vec<u8> {
    let mut p = vec![0u8; 64];
    p[0..4].copy_from_slice(&3u32.to_le_bytes());
    p[4..8].copy_from_slice(&receiver.to_le_bytes());
    p
}

fn wg_transport(receiver: u32, counter: u64, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 16];
    p[0..4].copy_from_slice(&4u32.to_le_bytes());
    p[4..8].copy_from_slice(&receiver.to_le_bytes());
    p[8..16].copy_from_slice(&counter.to_le_bytes());
    p.extend_from_slice(payload);
    p
}

#[test]
fn wireguard_looks_like() {
    assert!(wireguard::looks_like(&[1, 0, 0, 0]));
    assert!(wireguard::looks_like(&[4, 0, 0, 0, 1, 2, 3]));
    assert!(!wireguard::looks_like(&[1, 0, 0]));
    assert!(!wireguard::looks_like(&[0, 0, 0, 0]));
    assert!(!wireguard::looks_like(&[5, 0, 0, 0]));
    assert!(!wireguard::looks_like(&[1, 0, 0, 1]));
    assert!(!wireguard::looks_like(&[0x16, 0xfe, 0xfd, 0x00]));
}

#[test]
fn wireguard_handshake_initiation() {
    let payload = wg_init(0x11223344);
    let pkt = run_dissect(&payload, 0, wireguard::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert!(pkt.has_protocol("wireguard"));
    assert_eq!(pkt.field("wireguard.type").unwrap().value, FieldValue::U64(1));
    assert_eq!(pkt.display("wireguard.type"), Some("Handshake Initiation"));
    assert_eq!(
        pkt.field("wireguard.sender_index").unwrap().value,
        FieldValue::U64(0x11223344)
    );
    assert_eq!(pkt.display("wireguard.sender_index"), Some("0x11223344"));
    assert!(pkt.field("wireguard.receiver_index").is_none());
    assert!(pkt.field("wireguard.counter").is_none());
    assert_eq!(pkt.info, "Handshake Initiation sender=0x11223344");
}

#[test]
fn wireguard_response_cookie_transport() {
    let resp = wg_response(0xaabbccdd, 0x11223344);
    let pkt = run_dissect(&resp, 0, wireguard::dissect);
    assert_single_layer_covers(&pkt, 0, resp.len());
    assert_eq!(pkt.field("wireguard.type").unwrap().value, FieldValue::U64(2));
    assert_eq!(
        pkt.field("wireguard.sender_index").unwrap().value,
        FieldValue::U64(0xaabbccdd)
    );
    assert_eq!(
        pkt.field("wireguard.receiver_index").unwrap().value,
        FieldValue::U64(0x11223344)
    );

    let cookie = wg_cookie(0xdeadbeef);
    let pkt = run_dissect(&cookie, 0, wireguard::dissect);
    assert_single_layer_covers(&pkt, 0, cookie.len());
    assert_eq!(pkt.field("wireguard.type").unwrap().value, FieldValue::U64(3));
    assert_eq!(
        pkt.field("wireguard.receiver_index").unwrap().value,
        FieldValue::U64(0xdeadbeef)
    );
    assert_eq!(pkt.display("wireguard.receiver_index"), Some("0xdeadbeef"));

    let data = wg_transport(0x0badf00d, 0x0102030405060708, &[0xde, 0xad, 0xbe, 0xef]);
    let pkt = run_dissect(&data, 0, wireguard::dissect);
    assert_single_layer_covers(&pkt, 0, data.len());
    assert_eq!(pkt.field("wireguard.type").unwrap().value, FieldValue::U64(4));
    assert_eq!(pkt.display("wireguard.type"), Some("Transport Data"));
    assert_eq!(
        pkt.field("wireguard.receiver_index").unwrap().value,
        FieldValue::U64(0x0badf00d)
    );
    assert_eq!(
        pkt.field("wireguard.counter").unwrap().value,
        FieldValue::U64(0x0102030405060708)
    );
    assert_eq!(
        pkt.info,
        "Transport Data receiver=0x0badf00d counter=72623859790382856"
    );
}

#[test]
fn wireguard_truncated_and_invalid_fall_back_to_data() {
    // Type 1 truncated to 20 bytes: looks_like true, but too short for a handshake.
    let mut short = wg_init(1);
    short.truncate(20);
    let pkt = run_dissect(&short, 0, wireguard::dissect);
    assert_single_layer_covers(&pkt, 0, short.len());
    assert!(pkt.has_protocol("data"));
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("truncated")));

    // Type 4 header only 8 bytes.
    let mut short = wg_transport(1, 1, &[]);
    short.truncate(8);
    let pkt = run_dissect(&short, 0, wireguard::dissect);
    assert_single_layer_covers(&pkt, 0, 8);
    assert!(pkt.has_protocol("data"));

    // Invalid type byte.
    let bad = [9u8, 0, 0, 0, 1, 2, 3, 4];
    let pkt = run_dissect(&bad, 0, wireguard::dissect);
    assert_single_layer_covers(&pkt, 0, bad.len());
    assert!(pkt.has_protocol("data"));
    assert!(!pkt.has_protocol("wireguard"));
}

#[test]
fn wireguard_over_udp_heuristic_dispatch() {
    let f1 = eth_ipv4_udp(51820, 51820, &wg_init(0x01020304));
    let f2 = eth_ipv4_udp(51820, 51820, &wg_transport(0x01020304, 5, &[1, 2, 3, 4]));
    let cap = run_capture(vec![f1, f2]);
    assert_eq!(
        cap.frames[0].field("frame.protocols").unwrap().display,
        "eth:ip:udp:wireguard"
    );
    assert_eq!(
        cap.frames[0].field("wireguard.sender_index").unwrap().value,
        FieldValue::U64(0x01020304)
    );
    assert_eq!(cap.frames[1].field("wireguard.type").unwrap().value, FieldValue::U64(4));
    assert_eq!(cap.frames[1].field("wireguard.counter").unwrap().value, FieldValue::U64(5));
}

// ---------------- DTLS ----------------

fn ext(etype: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&etype.to_be_bytes());
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    v
}

fn dtls_record(ctype: u8, version: u16, epoch: u16, seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(ctype);
    v.extend_from_slice(&version.to_be_bytes());
    v.extend_from_slice(&epoch.to_be_bytes());
    let seq_bytes = seq.to_be_bytes();
    v.extend_from_slice(&seq_bytes[2..8]);
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn dtls_handshake(
    htype: u8,
    total_len: usize,
    msg_seq: u16,
    frag_off: usize,
    body: &[u8],
) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(htype);
    v.push((total_len >> 16) as u8);
    v.push((total_len >> 8) as u8);
    v.push(total_len as u8);
    v.extend_from_slice(&msg_seq.to_be_bytes());
    v.push((frag_off >> 16) as u8);
    v.push((frag_off >> 8) as u8);
    v.push(frag_off as u8);
    let frag_len = body.len();
    v.push((frag_len >> 16) as u8);
    v.push((frag_len >> 8) as u8);
    v.push(frag_len as u8);
    v.extend_from_slice(body);
    v
}

fn dtls_client_hello_body() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0xfefdu16.to_be_bytes()); // DTLS 1.2
    b.extend_from_slice(&[0x5a; 32]); // random
    b.push(0); // session id len
    b.push(0); // cookie len (DTLS-specific)
    let ciphers: [u16; 3] = [0xc02f, 0xc030, 0xcca8];
    b.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        b.extend_from_slice(&c.to_be_bytes());
    }
    b.extend_from_slice(&[1, 0]); // compression: null

    // SNI example.com
    let mut sni = Vec::new();
    sni.extend_from_slice(&(3u16 + 11).to_be_bytes()); // list length
    sni.push(0x00); // host_name
    sni.extend_from_slice(&11u16.to_be_bytes());
    sni.extend_from_slice(b"example.com");

    // ALPN: h2, http/1.1
    let mut alpn = Vec::new();
    alpn.extend_from_slice(&0x000cu16.to_be_bytes());
    alpn.push(2);
    alpn.extend_from_slice(b"h2");
    alpn.push(8);
    alpn.extend_from_slice(b"http/1.1");

    // supported_groups: x25519 (29), secp256r1 (23)
    let mut groups = vec![0u8, 4];
    groups.extend_from_slice(&0x001du16.to_be_bytes());
    groups.extend_from_slice(&0x0017u16.to_be_bytes());

    // ec_point_formats: uncompressed (0)
    let pf = vec![1u8, 0u8];

    let mut exts = Vec::new();
    exts.extend_from_slice(&ext(0x0000, &sni));
    exts.extend_from_slice(&ext(0x0010, &alpn));
    exts.extend_from_slice(&ext(0x000a, &groups));
    exts.extend_from_slice(&ext(0x000b, &pf));
    exts.extend_from_slice(&ext(0x1a1a, &[0u8, 0, 0, 0])); // GREASE extension

    b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    b.extend_from_slice(&exts);
    b
}

fn dtls_client_hello_record() -> Vec<u8> {
    let body = dtls_client_hello_body();
    let hs = dtls_handshake(1, body.len(), 0, 0, &body);
    dtls_record(22, 0xfefd, 0, 1, &hs)
}

#[test]
fn dtls_looks_like() {
    assert!(dtls::looks_like(&[22, 0xfe, 0xfd]));
    assert!(dtls::looks_like(&[20, 0xfe, 0xff]));
    assert!(dtls::looks_like(&[23, 0xfe, 0xfc]));
    assert!(!dtls::looks_like(&[22, 0x03, 0x03])); // TLS, not DTLS
    assert!(!dtls::looks_like(&[19, 0xfe, 0xfd])); // content type not 20..=23
    assert!(!dtls::looks_like(&[22, 0xfe, 0xfe])); // version not allowed
    assert!(!dtls::looks_like(&[22, 0xfe])); // too short
    assert!(!dtls::looks_like(&[]));
}

#[test]
fn dtls_client_hello_sni_alpn_ja3() {
    let rec = dtls_client_hello_record();
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert_single_layer_covers(&pkt, 0, rec.len());
    assert!(pkt.has_protocol("dtls"));
    assert_eq!(
        pkt.field("dtls.record.content_type").unwrap().value,
        FieldValue::U64(22)
    );
    assert_eq!(pkt.display("dtls.record.content_type"), Some("Handshake"));
    assert_eq!(pkt.display("dtls.record.version"), Some("0xfefd"));
    assert_eq!(pkt.field("dtls.handshake.type").unwrap().value, FieldValue::U64(1));
    assert_eq!(
        pkt.display("dtls.handshake.extensions_server_name"),
        Some("example.com")
    );
    assert_eq!(
        pkt.display("dtls.handshake.extensions_alpn_str"),
        Some("h2,http/1.1")
    );
    let ja3 = pkt
        .display("dtls.handshake.ja3")
        .expect("ja3 present")
        .to_string();
    assert!(is_lower_hex32(&ja3), "ja3 not 32 hex chars: {}", ja3);
    // Same JA3 formula as tls.rs: version, ciphers, extensions, groups, point formats.
    let expected = md5_hex("65277,49199-49200-52392,0-16-10-11,29-23,0");
    assert_eq!(ja3, expected);
    assert_eq!(pkt.info, "Client Hello (SNI=example.com)");
}

#[test]
fn dtls_client_hello_without_sni() {
    let mut body = Vec::new();
    body.extend_from_slice(&0xfefdu16.to_be_bytes());
    body.extend_from_slice(&[0u8; 32]);
    body.push(0); // session id
    body.push(0); // cookie
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.extend_from_slice(&[1, 0]); // compression
    let hs = dtls_handshake(1, body.len(), 0, 0, &body);
    let rec = dtls_record(22, 0xfefd, 0, 1, &hs);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert_single_layer_covers(&pkt, 0, rec.len());
    assert_eq!(pkt.field("dtls.handshake.type").unwrap().value, FieldValue::U64(1));
    assert_eq!(pkt.display("dtls.handshake.extensions_server_name"), None);
    assert_eq!(pkt.display("dtls.handshake.extensions_alpn_str"), None);
    assert!(is_lower_hex32(pkt.display("dtls.handshake.ja3").unwrap()));
    assert_eq!(pkt.info, "Client Hello");
}

#[test]
fn dtls_multi_record_datagram() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&dtls_client_hello_record());
    payload.extend_from_slice(&dtls_record(20, 0xfefd, 0, 2, &[0x01]));
    payload.extend_from_slice(&dtls_record(23, 0xfefd, 1, 3, &[1, 2, 3, 4]));
    let pkt = run_dissect(&payload, 0, dtls::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert_eq!(pkt.fields("dtls.record.content_type").count(), 3);
    let types: Vec<&str> = pkt
        .fields("dtls.record.content_type")
        .map(|f| f.display.as_str())
        .collect();
    assert_eq!(types, vec!["Handshake", "Change Cipher Spec", "Application Data"]);
    assert_eq!(pkt.display("dtls.record.version"), Some("0xfefd"));
    assert_eq!(
        pkt.display("dtls.handshake.extensions_server_name"),
        Some("example.com")
    );
    assert_eq!(pkt.info, "Client Hello (SNI=example.com)");
}

#[test]
fn dtls_application_data_only() {
    let rec = dtls_record(23, 0xfefd, 1, 9, &[0xaa; 20]);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert_single_layer_covers(&pkt, 0, rec.len());
    assert_eq!(
        pkt.field("dtls.record.content_type").unwrap().value,
        FieldValue::U64(23)
    );
    assert_eq!(pkt.fields("dtls.record.content_type").count(), 1);
    assert_eq!(pkt.info, "Application Data");
}

#[test]
fn dtls_fragmented_client_hello_flagged_not_parsed() {
    let body = dtls_client_hello_body();
    // Split ClientHello: first fragment starts at offset 16 (non-zero).
    let frag = &body[16..];
    let hs = dtls_handshake(1, body.len(), 0, 16, frag);
    let rec = dtls_record(22, 0xfefd, 0, 1, &hs);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert_single_layer_covers(&pkt, 0, rec.len());
    assert_eq!(pkt.field("dtls.handshake.type").unwrap().value, FieldValue::U64(1));
    assert_eq!(pkt.display("dtls.handshake.extensions_server_name"), None);
    assert_eq!(pkt.display("dtls.handshake.ja3"), None);
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("fragmented")));
    assert_eq!(pkt.info, "Client Hello (fragmented)");
}

#[test]
fn dtls_malformed_and_truncated_fall_back_to_data() {
    // Looks-like header but shorter than 13 bytes.
    let pkt = run_dissect(&[22, 0xfe, 0xfd, 0, 0, 0, 0], 0, dtls::dissect);
    assert_single_layer_covers(&pkt, 0, 7);
    assert!(pkt.has_protocol("data"));
    assert!(pkt.expert.iter().any(|e| e.message.contains("DTLS")));

    // Declared record length exceeds datagram.
    let mut rec = dtls_client_hello_record();
    rec.truncate(rec.len() - 5);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert_single_layer_covers(&pkt, 0, rec.len());
    assert!(pkt.has_protocol("data"));
    assert!(pkt.expert.iter().any(|e| e.message.contains("truncated")));

    // First record OK, second record truncated: layer emitted with Note.
    let mut two = dtls_client_hello_record();
    let second = dtls_record(23, 0xfefd, 1, 2, &[0x01, 0x02, 0x03, 0x04]);
    two.extend_from_slice(&second[..second.len() - 2]);
    let pkt = run_dissect(&two, 0, dtls::dissect);
    assert_single_layer_covers(&pkt, 0, two.len());
    assert!(pkt.has_protocol("dtls"));
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.message.contains("DTLS record truncated")));
    assert_eq!(pkt.fields("dtls.record.content_type").count(), 1);

    // Handshake body truncated inside record.
    let mut hs = dtls_handshake(1, 200, 0, 0, &dtls_client_hello_body());
    hs.truncate(40);
    let rec = dtls_record(22, 0xfefd, 0, 1, &hs);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert_single_layer_covers(&pkt, 0, rec.len());
    assert!(pkt.has_protocol("dtls"));
    assert!(pkt.expert.iter().any(|e| e.message.contains("DTLS")));

    // ClientHello body itself malformed (valid handshake framing, garbage body).
    let bad_body = vec![0u8; 10];
    let hs = dtls_handshake(1, bad_body.len(), 0, 0, &bad_body);
    let rec = dtls_record(22, 0xfefd, 0, 1, &hs);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert_single_layer_covers(&pkt, 0, rec.len());
    assert!(pkt.expert.iter().any(|e| e.message.contains("ClientHello")));
    assert_eq!(pkt.display("dtls.handshake.extensions_server_name"), None);

    // Garbage payload with wrong content type (would not be dispatched, but direct call is safe).
    let pkt = run_dissect(&[0x99; 30], 0, dtls::dissect);
    assert_single_layer_covers(&pkt, 0, 30);
    assert!(pkt.has_protocol("data"));
}

#[test]
fn dtls_over_udp_heuristic_dispatch() {
    let f1 = eth_ipv4_udp(50000, 5684, &dtls_client_hello_record());
    let f2 = eth_ipv4_udp(50000, 5684, &dtls_record(23, 0xfefd, 1, 5, &[7; 16]));
    let cap = run_capture(vec![f1, f2]);
    assert_eq!(
        cap.frames[0].field("frame.protocols").unwrap().display,
        "eth:ip:udp:dtls"
    );
    assert_eq!(
        cap.frames[0].display("dtls.handshake.extensions_server_name"),
        Some("example.com")
    );
    assert!(is_lower_hex32(
        cap.frames[0].display("dtls.handshake.ja3").unwrap()
    ));
    assert_eq!(cap.frames[1].info, "Application Data");
}

// ---------------- determinism + end-to-end capture invariants ----------------

fn mixed_frames() -> Vec<Vec<u8>> {
    vec![
        eth_ipv4_udp(50000, 161, &snmp_get_request()),
        eth_ipv4_udp(40001, 1812, &radius_access_request()),
        eth_ipv4_udp(51820, 51820, &wg_init(0x0a0b0c0d)),
        eth_ipv4_udp(51820, 51820, &wg_transport(0x0a0b0c0d, 1, &[9, 8, 7, 6])),
        eth_ipv4_udp(50000, 5684, &dtls_client_hello_record()),
        eth_ipv4_udp(40002, 1813, &radius_packet(4, 3, [0u8; 16], &[])),
        eth_ipv4_udp(50001, 161, &[0x30, 0x02, 0x02, 0x01]),
    ]
}

#[test]
fn mixed_capture_invariants_and_determinism() {
    let cap1 = run_capture(mixed_frames());
    let cap2 = run_capture(mixed_frames());
    assert_eq!(cap1.frames.len(), 7);

    // All frames are fully accounted for and tile contiguously (run_capture checks invariants).
    for f in &cap1.frames {
        assert_eq!(f.consumed, f.meta.captured_len as usize, "frame {}", f.meta.number);
    }
    assert_eq!(
        cap1.frames[0].field("frame.protocols").unwrap().display,
        "eth:ip:udp:snmp"
    );
    assert_eq!(
        cap1.frames[1].field("frame.protocols").unwrap().display,
        "eth:ip:udp:radius"
    );
    assert_eq!(
        cap1.frames[2].field("frame.protocols").unwrap().display,
        "eth:ip:udp:wireguard"
    );
    assert_eq!(
        cap1.frames[4].field("frame.protocols").unwrap().display,
        "eth:ip:udp:dtls"
    );
    // Malformed SNMP frame falls back to data.
    assert!(cap1.frames[6].has_protocol("data"));
    assert_eq!(
        cap1.frames[6].field("frame.protocols").unwrap().display,
        "eth:ip:udp:data"
    );

    // Deterministic output: identical JSON for two independent dissections.
    let j1 = serde_json::to_string(&cap1.frames).unwrap();
    let j2 = serde_json::to_string(&cap2.frames).unwrap();
    assert_eq!(j1, j2);
    assert_eq!(cap1.summary.frames, cap2.summary.frames);
    assert_eq!(
        serde_json::to_string(&cap1.summary).unwrap(),
        serde_json::to_string(&cap2.summary).unwrap()
    );
}

#[test]
fn garbage_payloads_never_panic() {
    let lengths = [0usize, 1, 2, 3, 4, 5, 12, 13, 14, 19, 20, 21, 63, 64, 91, 92, 147, 148];
    for &len in &lengths {
        let payload: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
        for (name, _) in [("snmp", 0), ("radius", 1), ("wireguard", 2), ("dtls", 3)] {
            let pkt = match name {
                "snmp" => run_dissect(&payload, 0, snmp::dissect),
                "radius" => run_dissect(&payload, 0, radius::dissect),
                "wireguard" => run_dissect(&payload, 0, wireguard::dissect),
                _ => run_dissect(&payload, 0, dtls::dissect),
            };
            assert_single_layer_covers(&pkt, 0, payload.len());
        }
    }
    // Crafted WireGuard-looking and DTLS-looking garbage of exact sizes.
    for len in [4usize, 16, 64, 92, 148] {
        let mut p = vec![0u8; len];
        p[0] = 1;
        if len >= 4 {
            p[3] = 0;
        }
        let pkt = run_dissect(&p, 0, wireguard::dissect);
        assert_single_layer_covers(&pkt, 0, len);
        p[0] = 22;
        p[1] = 0xfe;
        p[2] = 0xfd;
        let pkt = run_dissect(&p, 0, dtls::dissect);
        assert_single_layer_covers(&pkt, 0, len);
    }
}
