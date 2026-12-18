//! IPv4/IPv6 fragment reassembly and IPv6 extension header chain tests.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::capture::Capture;
use sharkpipe_core::invariants::check_invariants;
use sharkpipe_core::types::{FieldValue, Packet, RawFrame, Severity};

const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;

const V6_SRC: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
];
const V6_DST: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x22,
];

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

fn run_capture(raws: Vec<RawFrame>) -> Capture {
    let cap = Capture::from_raw("test".into(), raws);
    assert_tiling(&cap.frames);
    let report = check_invariants(&cap.frames, &cap.flows);
    assert!(
        report.ok,
        "invariant report failed: {:#?}",
        report.checks.iter().filter(|c| !c.ok).collect::<Vec<_>>()
    );
    assert!(cap.invariants.ok);
    cap
}

/// Non-reassembled protocol layers must tile [0, captured_len) contiguously.
fn assert_tiling(pkts: &[Packet]) {
    for p in pkts {
        let mut pos = 0usize;
        for l in p
            .layers
            .iter()
            .filter(|l| l.protocol != "frame" && !l.reassembled)
        {
            assert_eq!(
                l.start, pos,
                "frame {}: layer {} starts at {} (expected {})",
                p.meta.number, l.protocol, l.start, pos
            );
            assert!(
                l.end >= l.start,
                "frame {}: layer {} has end {} < start {}",
                p.meta.number,
                l.protocol,
                l.end,
                l.start
            );
            pos = l.end;
        }
        assert_eq!(
            pos, p.meta.captured_len as usize,
            "frame {}: protocol layers cover 0..{} of {} bytes",
            p.meta.number, pos, p.meta.captured_len
        );
    }
}

fn u64_field(p: &Packet, name: &str) -> u64 {
    match p.field(name).unwrap_or_else(|| panic!("missing field {}", name)).value {
        FieldValue::U64(v) => v,
        ref other => panic!("field {} is not U64: {:?}", name, other),
    }
}

fn bool_field(p: &Packet, name: &str) -> bool {
    match p.field(name).unwrap_or_else(|| panic!("missing field {}", name)).value {
        FieldValue::Bool(v) => v,
        ref other => panic!("field {} is not Bool: {:?}", name, other),
    }
}

fn u64_fields(p: &Packet, name: &str) -> Vec<u64> {
    p.fields(name)
        .map(|f| match f.value {
            FieldValue::U64(v) => v,
            ref other => panic!("field {} is not U64: {:?}", name, other),
        })
        .collect()
}

fn protos(p: &Packet) -> Vec<&str> {
    p.layers.iter().map(|l| l.protocol.as_str()).collect()
}

fn has_expert(p: &Packet, needle: &str, severity: Severity) -> bool {
    p.expert
        .iter()
        .any(|e| e.message.contains(needle) && e.severity == severity)
}

// ---------------------------------------------------------------------------
// Frame builders
// ---------------------------------------------------------------------------

fn eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&DST_MAC);
    v.extend_from_slice(&SRC_MAC);
    v.extend_from_slice(&ethertype.to_be_bytes());
    v.extend_from_slice(payload);
    v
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

fn checksum_v6(src: [u8; 16], dst: [u8; 16], nxt: u8, segment: &[u8]) -> u16 {
    let mut buf = Vec::new();
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, nxt]);
    buf.extend_from_slice(segment);
    internet_checksum(&buf)
}

fn udp_dgram(sport: u16, dport: u16, payload: &[u8], cksum: impl FnOnce(&[u8]) -> u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(payload);
    let ck = cksum(&v);
    v[6..8].copy_from_slice(&ck.to_be_bytes());
    v
}

fn udp_v4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    udp_dgram(sport, dport, payload, |d| checksum_v4(src, dst, 17, d))
}

fn udp_v6(src: [u8; 16], dst: [u8; 16], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    udp_dgram(sport, dport, payload, |d| checksum_v6(src, dst, 17, d))
}

fn ipv4_header(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    payload: &[u8],
    id: u16,
    flags_frag: u16,
) -> Vec<u8> {
    let mut v = vec![0u8; 20];
    v[0] = 0x45;
    let total_len = (20 + payload.len()) as u16;
    v[2..4].copy_from_slice(&total_len.to_be_bytes());
    v[4..6].copy_from_slice(&id.to_be_bytes());
    v[6..8].copy_from_slice(&flags_frag.to_be_bytes());
    v[8] = 64;
    v[9] = proto;
    v[12..16].copy_from_slice(&src);
    v[16..20].copy_from_slice(&dst);
    let ck = internet_checksum(&v);
    v[10..12].copy_from_slice(&ck.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    ipv4_header(src, dst, proto, payload, 0x1234, 0x4000)
}

fn ipv4_frag(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    payload: &[u8],
    id: u16,
    offset_bytes: usize,
    mf: bool,
) -> Vec<u8> {
    assert_eq!(offset_bytes % 8, 0);
    let mut flags_frag: u16 = ((offset_bytes / 8) as u16) & 0x1fff;
    if mf {
        flags_frag |= 0x2000;
    }
    ipv4_header(src, dst, proto, payload, id, flags_frag)
}

fn ipv6(src: [u8; 16], dst: [u8; 16], nxt: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(0x60);
    v.extend_from_slice(&[0, 0, 0]);
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.push(nxt);
    v.push(64);
    v.extend_from_slice(&src);
    v.extend_from_slice(&dst);
    v.extend_from_slice(payload);
    v
}

fn ext_opts_header(next: u8, hdr_ext_len: u8) -> Vec<u8> {
    let len = (hdr_ext_len as usize + 1) * 8;
    let mut v = vec![0u8; len];
    v[0] = next;
    v[1] = hdr_ext_len;
    v
}

fn frag6_header(nxt: u8, offset_bytes: usize, more: bool, id: u32) -> Vec<u8> {
    assert_eq!(offset_bytes % 8, 0);
    let mut off_m: u16 = ((offset_bytes / 8) as u16) << 3;
    if more {
        off_m |= 0x0001;
    }
    let mut v = vec![0u8; 8];
    v[0] = nxt;
    v[2..4].copy_from_slice(&off_m.to_be_bytes());
    v[4..8].copy_from_slice(&id.to_be_bytes());
    v
}

fn dns_query() -> Vec<u8> {
    let mut dns = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    dns.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ]);
    dns.extend_from_slice(&[0, 1, 0, 1]);
    dns
}

// ---------------------------------------------------------------------------
// IPv4 fragmentation
// ---------------------------------------------------------------------------

#[test]
fn ipv4_udp_dns_three_fragments_in_order() {
    let sip = [10, 3, 0, 1];
    let dip = [10, 3, 0, 2];
    let dns = dns_query();
    let dgram = udp_v4(sip, dip, 51234, 53, &dns);
    assert_eq!(dgram.len(), 37);

    let f1 = eth(ETHERTYPE_IPV4, &ipv4_frag(sip, dip, 17, &dgram[0..16], 0x4242, 0, true));
    let f2 = eth(ETHERTYPE_IPV4, &ipv4_frag(sip, dip, 17, &dgram[16..32], 0x4242, 16, true));
    let f3 = eth(ETHERTYPE_IPV4, &ipv4_frag(sip, dip, 17, &dgram[32..37], 0x4242, 32, false));
    let cap = run_capture(vec![
        raw(1, f1.clone()),
        raw(2, f2.clone()),
        raw(3, f3.clone()),
    ]);

    // Fragment frames: ip + data, fragment Note, and the post-loop reassembled Note.
    for (idx, offset) in [(0usize, 0u64), (1, 16)] {
        let p = &cap.frames[idx];
        assert_eq!(protos(p), vec!["frame", "eth", "ip", "data"]);
        assert_eq!(u64_field(p, "ip.frag_offset"), offset);
        assert!(bool_field(p, "ip.flags.mf"));
        assert!(has_expert(
            p,
            &format!("IPv4 fragment (offset {}, 1 more)", offset),
            Severity::Note
        ));
        assert!(has_expert(
            p,
            "IPv4 fragment reassembled in frame 3",
            Severity::Note
        ));
        assert!(!p.has_protocol("udp"));
        assert_eq!(p.consumed, p.meta.captured_len as usize);
    }

    // Completing frame carries the reassembled udp + dns layers.
    let p3 = &cap.frames[2];
    assert_eq!(u64_field(p3, "ip.frag_offset"), 32);
    assert!(!bool_field(p3, "ip.flags.mf"));
    assert!(has_expert(p3, "IPv4 fragment (offset 32, 0 more)", Severity::Note));
    assert!(has_expert(
        p3,
        "IPv4 fragment reassembled in frame 3",
        Severity::Note
    ));
    assert_eq!(
        protos(p3),
        vec!["frame", "eth", "ip", "data", "udp", "dns"]
    );
    assert!(p3.layer("udp").unwrap().reassembled);
    assert!(p3.layer("dns").unwrap().reassembled);
    assert_eq!(u64_field(p3, "udp.srcport"), 51234);
    assert_eq!(u64_field(p3, "udp.dstport"), 53);
    assert_eq!(u64_field(p3, "udp.length"), 37);
    assert_eq!(u64_field(p3, "udp.checksum.status"), 1);
    assert_eq!(u64_field(p3, "dns.id"), 0x1234);
    assert_eq!(p3.top_protocol, "dns");
    assert_eq!(p3.consumed, f3.len());
}

#[test]
fn ipv4_fragments_out_of_order_still_reassemble() {
    let sip = [10, 3, 1, 1];
    let dip = [10, 3, 1, 2];
    let payload = b"0123456789abcdef";
    let dgram = udp_v4(sip, dip, 40000, 50000, payload);
    assert_eq!(dgram.len(), 24);

    // Second fragment arrives before the first.
    let second = eth(
        ETHERTYPE_IPV4,
        &ipv4_frag(sip, dip, 17, &dgram[16..24], 0x7777, 16, false),
    );
    let first = eth(
        ETHERTYPE_IPV4,
        &ipv4_frag(sip, dip, 17, &dgram[0..16], 0x7777, 0, true),
    );
    let cap = run_capture(vec![raw(1, second), raw(2, first)]);

    let p1 = &cap.frames[0];
    assert_eq!(protos(p1), vec!["frame", "eth", "ip", "data"]);
    assert!(!p1.has_protocol("udp"));
    assert!(has_expert(p1, "IPv4 fragment (offset 16, 0 more)", Severity::Note));
    assert!(has_expert(
        p1,
        "IPv4 fragment reassembled in frame 2",
        Severity::Note
    ));

    let p2 = &cap.frames[1];
    assert!(p2.has_protocol("udp"));
    assert!(p2.layer("udp").unwrap().reassembled);
    assert_eq!(u64_field(p2, "udp.srcport"), 40000);
    assert_eq!(u64_field(p2, "udp.dstport"), 50000);
    assert_eq!(u64_field(p2, "udp.length"), 24);
    assert_eq!(u64_field(p2, "udp.checksum.status"), 1);
    assert!(has_expert(
        p2,
        "IPv4 fragment reassembled in frame 2",
        Severity::Note
    ));
    assert_eq!(p2.consumed, p2.meta.captured_len as usize);
}

#[test]
fn ipv4_incomplete_fragments_never_reassemble() {
    let sip = [10, 3, 2, 1];
    let dip = [10, 3, 2, 2];
    let dgram = udp_v4(sip, dip, 40000, 50000, b"0123456789abcdef");

    // No fragment clears MF → the datagram never completes.
    let f1 = eth(ETHERTYPE_IPV4, &ipv4_frag(sip, dip, 17, &dgram[0..16], 0x8888, 0, true));
    let f2 = eth(ETHERTYPE_IPV4, &ipv4_frag(sip, dip, 17, &dgram[16..24], 0x8888, 16, true));
    let cap = run_capture(vec![raw(1, f1), raw(2, f2)]);

    for p in &cap.frames {
        assert_eq!(protos(p), vec!["frame", "eth", "ip", "data"]);
        assert!(!p.has_protocol("udp"));
        assert!(has_expert(p, "IPv4 fragment (offset", Severity::Note));
        assert!(!has_expert(p, "reassembled", Severity::Note));
        assert_eq!(p.consumed, p.meta.captured_len as usize);
    }
}

#[test]
fn ipv4_esp_and_ah_become_data_with_note() {
    let sip = [10, 4, 0, 1];
    let dip = [10, 4, 0, 2];

    let esp = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 50, b"ciphertext-junk"));
    let cap = run_capture(vec![raw(1, esp)]);
    let p = &cap.frames[0];
    assert_eq!(protos(p), vec!["frame", "eth", "ip", "data"]);
    assert!(has_expert(p, "ESP encrypted, not dissected", Severity::Note));
    assert_eq!(p.consumed, p.meta.captured_len as usize);

    let ah = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 51, b"ah-header-bytes"));
    let cap2 = run_capture(vec![raw(1, ah)]);
    let p2 = &cap2.frames[0];
    assert_eq!(protos(p2), vec!["frame", "eth", "ip", "data"]);
    assert!(has_expert(p2, "IPv4 AH header not decoded", Severity::Note));
    assert_eq!(p2.consumed, p2.meta.captured_len as usize);
}

// ---------------------------------------------------------------------------
// IPv6 extension headers
// ---------------------------------------------------------------------------

#[test]
fn ipv6_hop_by_hop_and_dest_opts_then_udp() {
    let payload = b"hello-v6";
    let dgram = udp_v6(V6_SRC, V6_DST, 40000, 50000, payload);
    let hbh = ext_opts_header(60, 0); // 8 bytes, next = Destination Options
    let dest = ext_opts_header(17, 1); // 16 bytes, next = UDP
    let mut v6_payload = Vec::new();
    v6_payload.extend_from_slice(&hbh);
    v6_payload.extend_from_slice(&dest);
    v6_payload.extend_from_slice(&dgram);
    let frame = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 0, &v6_payload));
    let cap = run_capture(vec![raw(1, frame.clone())]);
    let p = &cap.frames[0];

    assert_eq!(u64_field(p, "ipv6.nxt"), 0);
    assert_eq!(u64_fields(p, "ipv6.exthdr.type"), vec![0, 60]);
    assert_eq!(u64_fields(p, "ipv6.exthdr.len"), vec![8, 16]);
    assert_eq!(u64_fields(p, "ipv6.exthdr.nxt"), vec![60, 17]);

    let ext_layers: Vec<_> = p.layers.iter().filter(|l| l.protocol == "ipv6.ext").collect();
    assert_eq!(ext_layers.len(), 2);
    for l in &ext_layers {
        assert_eq!(l.name, "IPv6 Extension Header");
        assert!(!l.reassembled);
    }
    let eth_len = 14usize;
    let ipv6_end = eth_len + 40;
    assert_eq!((ext_layers[0].start, ext_layers[0].end), (ipv6_end, ipv6_end + 8));
    assert_eq!((ext_layers[1].start, ext_layers[1].end), (ipv6_end + 8, ipv6_end + 24));

    assert_eq!(
        protos(p),
        vec!["frame", "eth", "ipv6", "ipv6.ext", "ipv6.ext", "udp", "data"]
    );
    assert_eq!(u64_field(p, "udp.srcport"), 40000);
    assert_eq!(u64_field(p, "udp.dstport"), 50000);
    assert_eq!(u64_field(p, "udp.checksum.status"), 1);
    assert_eq!(p.consumed, frame.len());
}

#[test]
fn ipv6_esp_ah_and_no_next_header() {
    let esp_payload = vec![0xde; 24];
    let esp = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 50, &esp_payload));
    let cap = run_capture(vec![raw(1, esp)]);
    let p = &cap.frames[0];
    assert_eq!(protos(p), vec!["frame", "eth", "ipv6", "data"]);
    assert!(has_expert(p, "ESP encrypted, not dissected", Severity::Note));
    assert_eq!(p.consumed, p.meta.captured_len as usize);

    let ah_payload = vec![0x11; 16];
    let ah = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 51, &ah_payload));
    let cap2 = run_capture(vec![raw(1, ah)]);
    let p2 = &cap2.frames[0];
    assert_eq!(protos(p2), vec!["frame", "eth", "ipv6", "data"]);
    assert!(has_expert(p2, "IPv6 AH header not decoded", Severity::Note));
    assert_eq!(p2.consumed, p2.meta.captured_len as usize);

    let no_next = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 59, &[]));
    let cap3 = run_capture(vec![raw(1, no_next.clone())]);
    let p3 = &cap3.frames[0];
    assert_eq!(protos(p3), vec!["frame", "eth", "ipv6"]);
    assert!(p3.expert.is_empty());
    assert_eq!(p3.consumed, no_next.len());
}

#[test]
fn ipv6_ext_header_truncated_is_malformed() {
    // Advertises an 8-byte hop-by-hop header but supplies only 3 bytes of payload.
    let v6_payload = vec![60u8, 0, 0];
    let frame = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 0, &v6_payload));
    let cap = run_capture(vec![raw(1, frame.clone())]);
    let p = &cap.frames[0];
    assert_eq!(protos(p), vec!["frame", "eth", "ipv6", "data"]);
    assert!(p.expert.iter().any(|e| e.severity == Severity::Error));
    assert_eq!(p.consumed, frame.len());
}

// ---------------------------------------------------------------------------
// IPv6 fragmentation
// ---------------------------------------------------------------------------

#[test]
fn ipv6_fragment_two_fragments_reassemble() {
    let payload = b"0123456789abcdef";
    let dgram = udp_v6(V6_SRC, V6_DST, 40000, 50000, payload);
    assert_eq!(dgram.len(), 24);
    let id = 0xdead_beefu32;

    let mut frag1 = frag6_header(17, 0, true, id);
    frag1.extend_from_slice(&dgram[0..16]);
    let mut frag2 = frag6_header(17, 16, false, id);
    frag2.extend_from_slice(&dgram[16..24]);

    let f1 = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 44, &frag1));
    let f2 = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 44, &frag2));
    let cap = run_capture(vec![raw(1, f1.clone()), raw(2, f2.clone())]);

    let p1 = &cap.frames[0];
    assert_eq!(protos(p1), vec!["frame", "eth", "ipv6", "ipv6.ext", "data"]);
    assert_eq!(u64_field(p1, "ipv6.nxt"), 44);
    assert_eq!(u64_field(p1, "ipv6.exthdr.type"), 44);
    assert_eq!(u64_field(p1, "ipv6.exthdr.len"), 8);
    assert_eq!(u64_field(p1, "ipv6.exthdr.nxt"), 17);
    assert_eq!(u64_field(p1, "ipv6.frag.offset"), 0);
    assert!(bool_field(p1, "ipv6.frag.more"));
    assert_eq!(p1.display("ipv6.frag.id"), Some("0xdeadbeef"));
    assert!(has_expert(p1, "IPv6 fragment (offset 0, 1 more)", Severity::Note));
    assert!(has_expert(
        p1,
        "IPv6 fragment reassembled in frame 2",
        Severity::Note
    ));
    assert!(!p1.has_protocol("udp"));

    let p2 = &cap.frames[1];
    assert_eq!(u64_field(p2, "ipv6.frag.offset"), 16);
    assert!(!bool_field(p2, "ipv6.frag.more"));
    assert_eq!(p2.display("ipv6.frag.id"), Some("0xdeadbeef"));
    assert!(has_expert(p2, "IPv6 fragment (offset 16, 0 more)", Severity::Note));
    assert!(has_expert(
        p2,
        "IPv6 fragment reassembled in frame 2",
        Severity::Note
    ));
    assert_eq!(
        protos(p2),
        vec!["frame", "eth", "ipv6", "ipv6.ext", "data", "udp", "data"]
    );
    assert!(p2.layer("udp").unwrap().reassembled);
    assert_eq!(u64_field(p2, "udp.srcport"), 40000);
    assert_eq!(u64_field(p2, "udp.dstport"), 50000);
    assert_eq!(u64_field(p2, "udp.checksum.status"), 1);
    assert_eq!(p2.consumed, f2.len());
}

#[test]
fn ipv6_fragment_out_of_order_reassembles() {
    let payload = b"0123456789abcdef";
    let dgram = udp_v6(V6_SRC, V6_DST, 40000, 50000, payload);
    let id = 0x0bad_f00du32;

    let mut frag1 = frag6_header(17, 0, true, id);
    frag1.extend_from_slice(&dgram[0..16]);
    let mut frag2 = frag6_header(17, 16, false, id);
    frag2.extend_from_slice(&dgram[16..24]);

    let f1 = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 44, &frag1));
    let f2 = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 44, &frag2));
    // Last fragment arrives first.
    let cap = run_capture(vec![raw(1, f2), raw(2, f1)]);

    assert!(!cap.frames[0].has_protocol("udp"));
    assert!(has_expert(
        &cap.frames[0],
        "IPv6 fragment reassembled in frame 2",
        Severity::Note
    ));
    let p2 = &cap.frames[1];
    assert!(p2.has_protocol("udp"));
    assert!(p2.layer("udp").unwrap().reassembled);
    assert_eq!(u64_field(p2, "udp.srcport"), 40000);
    assert_eq!(u64_field(p2, "udp.checksum.status"), 1);
    assert_eq!(p2.consumed, p2.meta.captured_len as usize);
}

#[test]
fn ipv6_incomplete_fragments_never_reassemble() {
    let dgram = udp_v6(V6_SRC, V6_DST, 40000, 50000, b"0123456789abcdef");
    let id = 0x0000_1234u32;
    let mut frag = frag6_header(17, 0, true, id);
    frag.extend_from_slice(&dgram[0..16]);
    let frame = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 44, &frag));
    let cap = run_capture(vec![raw(1, frame)]);

    let p = &cap.frames[0];
    assert_eq!(protos(p), vec!["frame", "eth", "ipv6", "ipv6.ext", "data"]);
    assert!(!p.has_protocol("udp"));
    assert!(has_expert(p, "IPv6 fragment (offset 0, 1 more)", Severity::Note));
    assert_eq!(p.consumed, p.meta.captured_len as usize);
}
