//! L2–L4 dissector tests (eth/vlan/arp/ipv4/ipv6/tcp/udp/icmp/icmpv6).
//!
//! Frames are synthesised as raw bytes with correct checksums; every dissection is checked
//! against the shared invariants gate.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::dissect::{dissect_frame, DissectorState};
use sharkpipe_core::invariants::check_invariants;
use sharkpipe_core::types::{FieldValue, Packet, RawFrame, Severity};

const SYN: u8 = 0x02;
const FIN: u8 = 0x01;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_IPV6: u16 = 0x86dd;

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

fn run_frames(raws: &[RawFrame]) -> (Vec<Packet>, DissectorState) {
    let mut state = DissectorState::default();
    let pkts: Vec<Packet> = raws.iter().map(|r| dissect_frame(&mut state, r)).collect();
    assert_invariants(&pkts, &state);
    (pkts, state)
}

fn assert_invariants(pkts: &[Packet], state: &DissectorState) {
    // Strict tiling of the protocol layers (the synthetic `frame` layer spans everything).
    for p in pkts {
        let mut pos = 0usize;
        for l in p.layers.iter().filter(|l| l.protocol != "frame") {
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
    let report = check_invariants(pkts, &state.flows);
    assert!(
        report.ok,
        "invariant report failed: {:#?}",
        report.checks.iter().filter(|c| !c.ok).collect::<Vec<_>>()
    );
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

fn protos(p: &Packet) -> Vec<&str> {
    p.layers.iter().map(|l| l.protocol.as_str()).collect()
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

fn tcp_seg(
    sport: u16,
    dport: u16,
    seq: u32,
    ack_num: u32,
    flags: u8,
    payload: &[u8],
    cksum: impl FnOnce(&[u8]) -> u16,
) -> Vec<u8> {
    let mut seg = Vec::new();
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack_num.to_be_bytes());
    seg.push(0x50); // data offset = 5 (20 bytes)
    seg.push(flags);
    seg.extend_from_slice(&64240u16.to_be_bytes());
    seg.extend_from_slice(&[0, 0]); // checksum placeholder
    seg.extend_from_slice(&[0, 0]); // urgent pointer
    seg.extend_from_slice(payload);
    let ck = cksum(&seg);
    seg[16..18].copy_from_slice(&ck.to_be_bytes());
    seg
}

fn tcp_v4(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack_num: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    tcp_seg(sport, dport, seq, ack_num, flags, payload, |seg| {
        checksum_v4(src, dst, 6, seg)
    })
}

fn tcp_v6(
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    seq: u32,
    ack_num: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    tcp_seg(sport, dport, seq, ack_num, flags, payload, |seg| {
        checksum_v6(src, dst, 6, seg)
    })
}

fn udp_dgram(sport: u16, dport: u16, payload: &[u8], cksum: impl FnOnce(&[u8]) -> u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0]); // checksum placeholder
    v.extend_from_slice(payload);
    let ck = cksum(&v);
    v[6..8].copy_from_slice(&ck.to_be_bytes());
    v
}

fn udp_v4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    udp_dgram(sport, dport, payload, |d| checksum_v4(src, dst, 17, d))
}

#[allow(clippy::too_many_arguments)]
fn ipv4_full(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    payload: &[u8],
    id: u16,
    flags_frag: u16,
    options: &[u8],
) -> Vec<u8> {
    assert_eq!(options.len() % 4, 0);
    let ihl = 5 + options.len() / 4;
    let hdr_len = ihl * 4;
    let total_len = (hdr_len + payload.len()) as u16;
    let mut v = vec![0u8; hdr_len];
    v[0] = ((4 << 4) | ihl) as u8;
    v[2..4].copy_from_slice(&total_len.to_be_bytes());
    v[4..6].copy_from_slice(&id.to_be_bytes());
    v[6..8].copy_from_slice(&flags_frag.to_be_bytes());
    v[8] = 64; // TTL
    v[9] = proto;
    v[12..16].copy_from_slice(&src);
    v[16..20].copy_from_slice(&dst);
    v[20..].copy_from_slice(options);
    let ck = internet_checksum(&v);
    v[10..12].copy_from_slice(&ck.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    // DF set, frag offset 0.
    ipv4_full(src, dst, proto, payload, 0x1234, 0x4000, &[])
}

fn ipv6(
    src: [u8; 16],
    dst: [u8; 16],
    nxt: u8,
    payload: &[u8],
    tclass: u8,
    flow: u32,
) -> Vec<u8> {
    let mut v = Vec::new();
    v.push((6 << 4) | (tclass >> 4));
    v.push(((tclass & 0x0f) << 4) | (((flow >> 16) & 0x0f) as u8));
    v.push(((flow >> 8) & 0xff) as u8);
    v.push((flow & 0xff) as u8);
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.push(nxt);
    v.push(64); // hop limit
    v.extend_from_slice(&src);
    v.extend_from_slice(&dst);
    v.extend_from_slice(payload);
    v
}

fn icmp_message(icmp_type: u8, code: u8, rest: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(icmp_type);
    v.push(code);
    v.extend_from_slice(&[0, 0]); // checksum placeholder
    v.extend_from_slice(&rest);
    v.extend_from_slice(payload);
    let ck = internet_checksum(&v);
    v[2..4].copy_from_slice(&ck.to_be_bytes());
    v
}

fn icmp_echo(icmp_type: u8, ident: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut rest = [0u8; 4];
    rest[0..2].copy_from_slice(&ident.to_be_bytes());
    rest[2..4].copy_from_slice(&seq.to_be_bytes());
    icmp_message(icmp_type, 0, rest, payload)
}

fn arp_packet(opcode: u16, sha: [u8; 6], spa: [u8; 4], tha: [u8; 6], tpa: [u8; 4]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&1u16.to_be_bytes()); // htype = Ethernet
    v.extend_from_slice(&0x0800u16.to_be_bytes()); // ptype = IPv4
    v.push(6);
    v.push(4);
    v.extend_from_slice(&opcode.to_be_bytes());
    v.extend_from_slice(&sha);
    v.extend_from_slice(&spa);
    v.extend_from_slice(&tha);
    v.extend_from_slice(&tpa);
    v
}

const V6_SRC: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
];
const V6_DST: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x22,
];

// ---------------------------------------------------------------------------
// Ethernet / IPv4 / TCP
// ---------------------------------------------------------------------------

#[test]
fn eth_ipv4_tcp_basic_with_payload() {
    let sip = [192, 168, 1, 10];
    let dip = [192, 168, 1, 20];
    let payload = b"hello world";
    let seg = tcp_v4(sip, dip, 40000, 50000, 100, 0, PSH | ACK, payload);
    let frame = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 6, &seg));
    let (pkts, _state) = run_frames(&[raw(1, frame.clone())]);
    let p = &pkts[0];

    assert_eq!(p.meta.captured_len as usize, frame.len());
    assert_eq!(p.display("eth.src"), Some("02:00:00:00:00:01"));
    assert_eq!(p.display("eth.dst"), Some("02:00:00:00:00:02"));
    assert_eq!(p.display("eth.type"), Some("0x0800"));

    assert_eq!(u64_field(p, "ip.version"), 4);
    assert_eq!(u64_field(p, "ip.hdr_len"), 20);
    assert_eq!(u64_field(p, "ip.len"), (20 + seg.len()) as u64);
    assert_eq!(u64_field(p, "ip.id"), 0x1234);
    assert!(bool_field(p, "ip.flags.df"));
    assert!(!bool_field(p, "ip.flags.mf"));
    assert_eq!(u64_field(p, "ip.frag_offset"), 0);
    assert_eq!(u64_field(p, "ip.ttl"), 64);
    assert_eq!(u64_field(p, "ip.proto"), 6);
    assert_eq!(u64_field(p, "ip.checksum.status"), 1);
    assert_eq!(p.display("ip.src"), Some("192.168.1.10"));
    assert_eq!(p.display("ip.dst"), Some("192.168.1.20"));
    assert!(p.display("ip.checksum").unwrap().starts_with("0x"));

    assert_eq!(u64_field(p, "tcp.srcport"), 40000);
    assert_eq!(u64_field(p, "tcp.dstport"), 50000);
    assert_eq!(u64_field(p, "tcp.seq"), 100);
    assert_eq!(u64_field(p, "tcp.ack"), 0);
    assert_eq!(u64_field(p, "tcp.hdr_len"), 20);
    assert_eq!(u64_field(p, "tcp.flags"), (PSH | ACK) as u64);
    assert!(bool_field(p, "tcp.flags.psh"));
    assert!(bool_field(p, "tcp.flags.ack"));
    assert!(!bool_field(p, "tcp.flags.syn"));
    assert!(!bool_field(p, "tcp.flags.fin"));
    assert!(!bool_field(p, "tcp.flags.rst"));
    assert!(!bool_field(p, "tcp.flags.urg"));
    assert!(!bool_field(p, "tcp.flags.ece"));
    assert!(!bool_field(p, "tcp.flags.cwr"));
    assert_eq!(u64_field(p, "tcp.window_size_value"), 64240);
    assert_eq!(u64_field(p, "tcp.checksum.status"), 1);
    assert_eq!(u64_field(p, "tcp.len"), payload.len() as u64);
    assert_eq!(u64_field(p, "tcp.stream"), 0);
    assert_eq!(
        p.field("tcp.payload").unwrap().value,
        FieldValue::Bytes(payload.to_vec())
    );

    assert_eq!(p.info, "40000 → 50000 [PSH, ACK] Seq=100 Win=64240 Len=11");
    assert_eq!(protos(p), vec!["frame", "eth", "ip", "tcp", "data"]);
    assert_eq!(p.layers.last().unwrap().end, frame.len());
    assert_eq!(p.consumed, frame.len());
}

#[test]
fn tcp_syn_syn_ack_fin_info_and_flags() {
    let sip = [10, 0, 0, 1];
    let dip = [10, 0, 0, 2];
    let syn = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 6, &tcp_v4(sip, dip, 51234, 443, 0, 0, SYN, b"")));
    let syn_ack = eth(
        ETHERTYPE_IPV4,
        &ipv4(dip, sip, 6, &tcp_v4(dip, sip, 443, 51234, 0, 1, SYN | ACK, b"")),
    );
    let fin = eth(
        ETHERTYPE_IPV4,
        &ipv4(sip, dip, 6, &tcp_v4(sip, dip, 51234, 443, 101, 1, FIN | ACK, b"")),
    );
    let (pkts, _state) = run_frames(&[raw(1, syn), raw(2, syn_ack), raw(3, fin)]);

    let p0 = &pkts[0];
    assert_eq!(p0.info, "51234 → 443 [SYN] Seq=0 Win=64240 Len=0");
    assert!(bool_field(p0, "tcp.flags.syn"));
    assert!(!bool_field(p0, "tcp.flags.ack"));
    assert_eq!(u64_field(p0, "tcp.len"), 0);
    assert!(p0.field("tcp.payload").is_none());
    // No payload → tcp layer is the last layer and ends at frame_len.
    assert_eq!(protos(p0), vec!["frame", "eth", "ip", "tcp"]);
    assert_eq!(p0.layers.last().unwrap().end, p0.meta.captured_len as usize);

    let p1 = &pkts[1];
    assert_eq!(p1.info, "443 → 51234 [SYN, ACK] Seq=0 Win=64240 Len=0");
    assert!(bool_field(p1, "tcp.flags.syn"));
    assert!(bool_field(p1, "tcp.flags.ack"));
    assert_eq!(u64_field(p1, "tcp.stream"), 0);

    let p2 = &pkts[2];
    assert_eq!(p2.info, "51234 → 443 [FIN, ACK] Seq=101 Win=64240 Len=0");
    assert!(bool_field(p2, "tcp.flags.fin"));
    assert_eq!(u64_field(p2, "tcp.stream"), 0);
}

// ---------------------------------------------------------------------------
// VLAN
// ---------------------------------------------------------------------------

#[test]
fn vlan_tagged_ipv4() {
    let sip = [10, 0, 0, 1];
    let dip = [10, 0, 0, 2];
    let payload = b"vlan payload";
    let seg = tcp_v4(sip, dip, 40000, 50000, 5, 0, PSH | ACK, payload);
    let inner = ipv4(sip, dip, 6, &seg);

    // prio = 3, dei = 1, vlan id = 100
    let tci: u16 = (3 << 13) | (1 << 12) | 100;
    let mut tagged = Vec::new();
    tagged.extend_from_slice(&tci.to_be_bytes());
    tagged.extend_from_slice(&0x0800u16.to_be_bytes());
    tagged.extend_from_slice(&inner);
    let frame = eth(ETHERTYPE_VLAN, &tagged);

    let (pkts, _state) = run_frames(&[raw(1, frame.clone())]);
    let p = &pkts[0];

    // eth.type stays the outer 0x8100.
    assert_eq!(p.display("eth.type"), Some("0x8100"));
    assert_eq!(u64_field(p, "vlan.id"), 100);
    assert_eq!(u64_field(p, "vlan.priority"), 3);
    assert_eq!(u64_field(p, "vlan.dei"), 1);
    assert_eq!(p.display("vlan.inner_type"), Some("0x0800"));
    assert_eq!(
        protos(p),
        vec!["frame", "eth", "vlan", "ip", "tcp", "data"]
    );
    let vlan_layer = p.layer("vlan").unwrap();
    assert_eq!(vlan_layer.name, "802.1Q Virtual LAN");
    assert_eq!(vlan_layer.end - vlan_layer.start, 4);
    assert_eq!(u64_field(p, "ip.checksum.status"), 1);
    assert_eq!(u64_field(p, "tcp.srcport"), 40000);
    assert_eq!(u64_field(p, "tcp.checksum.status"), 1);
    assert_eq!(p.consumed, frame.len());
}

#[test]
fn vlan_stacked_tags() {
    let sip = [10, 0, 0, 1];
    let dip = [10, 0, 0, 2];
    let dgram = udp_v4(sip, dip, 40000, 50000, b"nested");
    let inner = ipv4(sip, dip, 17, &dgram);

    let mut payload = Vec::new();
    // Outer tag: id 10, inner ethertype 0x8100 (another tag).
    payload.extend_from_slice(&((10u16) | (0u16 << 13)).to_be_bytes());
    payload.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
    // Inner tag: id 20, inner ethertype IPv4.
    payload.extend_from_slice(&((20u16) | (5u16 << 13)).to_be_bytes());
    payload.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    payload.extend_from_slice(&inner);
    let frame = eth(ETHERTYPE_VLAN, &payload);

    let (pkts, _state) = run_frames(&[raw(1, frame.clone())]);
    let p = &pkts[0];
    let vlan_ids: Vec<u64> = p.fields("vlan.id").map(|f| match f.value {
        FieldValue::U64(v) => v,
        _ => panic!("vlan.id not u64"),
    }).collect();
    assert_eq!(vlan_ids, vec![10, 20]);
    assert_eq!(
        protos(p),
        vec!["frame", "eth", "vlan", "vlan", "ip", "udp", "data"]
    );
    assert_eq!(u64_field(p, "udp.srcport"), 40000);
    assert_eq!(p.consumed, frame.len());
}

// ---------------------------------------------------------------------------
// ARP
// ---------------------------------------------------------------------------

#[test]
fn arp_request_and_reply_info() {
    let sha = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let spa = [192, 168, 1, 10];
    let tha_zero = [0u8; 6];
    let tpa = [192, 168, 1, 1];

    // Request
    let req = eth(ETHERTYPE_ARP, &arp_packet(1, sha, spa, tha_zero, tpa));
    let (pkts, _state) = run_frames(&[raw(1, req.clone())]);
    let p = &pkts[0];
    assert_eq!(p.info, "Who has 192.168.1.1? Tell 192.168.1.10");
    assert_eq!(u64_field(p, "arp.opcode"), 1);
    assert_eq!(p.display("arp.src.hw_mac"), Some("02:00:00:00:00:01"));
    assert_eq!(p.display("arp.dst.hw_mac"), Some("00:00:00:00:00:00"));
    assert_eq!(p.display("arp.src.proto_ipv4"), Some("192.168.1.10"));
    assert_eq!(p.display("arp.dst.proto_ipv4"), Some("192.168.1.1"));
    assert_eq!(protos(p), vec!["frame", "eth", "arp"]);
    assert_eq!(p.consumed, req.len());

    // Reply, padded to the Ethernet minimum of 60 bytes → trailing padding lands in `data`.
    let mut reply_payload = arp_packet(2, sha, tpa, [0x02, 0x00, 0x00, 0x00, 0x00, 0x02], spa);
    reply_payload.extend_from_slice(&[0u8; 18]);
    let rep = eth(ETHERTYPE_ARP, &reply_payload);
    assert_eq!(rep.len(), 60);
    let (pkts2, _state2) = run_frames(&[raw(1, rep.clone())]);
    let p2 = &pkts2[0];
    assert_eq!(p2.info, "192.168.1.1 is at 02:00:00:00:00:01");
    assert_eq!(u64_field(p2, "arp.opcode"), 2);
    assert_eq!(protos(p2), vec!["frame", "eth", "arp", "data"]);
    assert_eq!(p2.layers.last().unwrap().end, rep.len());
    assert_eq!(p2.consumed, rep.len());
}

// ---------------------------------------------------------------------------
// IPv4 special cases
// ---------------------------------------------------------------------------

#[test]
fn ipv4_with_options_ihl_6() {
    let sip = [10, 1, 1, 1];
    let dip = [10, 1, 1, 2];
    let options = [0x01u8, 0x01, 0x01, 0x00]; // NOP, NOP, NOP, EOL
    let payload = b"abc";
    let seg = tcp_v4(sip, dip, 40000, 50000, 7, 0, ACK | PSH, payload);
    let inner = ipv4_full(sip, dip, 6, &seg, 0x0abc, 0x4000, &options);
    let frame = eth(ETHERTYPE_IPV4, &inner);

    let (pkts, _state) = run_frames(&[raw(1, frame.clone())]);
    let p = &pkts[0];
    assert_eq!(u64_field(p, "ip.hdr_len"), 24);
    assert_eq!(u64_field(p, "ip.len"), (24 + seg.len()) as u64);
    assert_eq!(u64_field(p, "ip.checksum.status"), 1);
    assert_eq!(protos(p), vec!["frame", "eth", "ip", "tcp", "data"]);
    let tcp_layer = p.layer("tcp").unwrap();
    assert_eq!(tcp_layer.start, 14 + 24);
    assert_eq!(u64_field(p, "tcp.srcport"), 40000);
    assert_eq!(u64_field(p, "tcp.checksum.status"), 1);
    assert_eq!(u64_field(p, "tcp.len"), payload.len() as u64);
    assert_eq!(p.consumed, frame.len());
}

#[test]
fn ipv4_fragmented_payload_becomes_data() {
    let sip = [10, 2, 0, 1];
    let dip = [10, 2, 0, 2];
    let frag_payload = vec![0xaa; 16];

    // First fragment: MF set, offset 0.
    let first = eth(
        ETHERTYPE_IPV4,
        &ipv4_full(sip, dip, 6, &frag_payload, 0x42, 0x2000, &[]),
    );
    // Later fragment: offset 1 (8 bytes), MF clear.
    let later = eth(
        ETHERTYPE_IPV4,
        &ipv4_full(sip, dip, 6, &frag_payload, 0x42, 0x0001, &[]),
    );

    let (pkts, _state) = run_frames(&[raw(1, first.clone()), raw(2, later.clone())]);

    let p = &pkts[0];
    assert!(p.has_protocol("ip"));
    assert!(!p.has_protocol("tcp"));
    assert!(p.has_protocol("data"));
    assert!(bool_field(p, "ip.flags.mf"));
    assert!(!bool_field(p, "ip.flags.df"));
    assert_eq!(u64_field(p, "ip.frag_offset"), 0);
    assert_eq!(protos(p), vec!["frame", "eth", "ip", "data"]);
    assert!(p
        .expert
        .iter()
        .any(|e| e.message.contains("Fragmented IPv4") && e.severity == Severity::Note));
    assert_eq!(p.layers.last().unwrap().end, first.len());
    assert_eq!(p.consumed, first.len());

    let p2 = &pkts[1];
    assert!(!bool_field(p2, "ip.flags.mf"));
    assert_eq!(u64_field(p2, "ip.frag_offset"), 8);
    assert!(!p2.has_protocol("tcp"));
    assert!(p2.has_protocol("data"));
    assert_eq!(p2.consumed, later.len());
}

#[test]
fn bad_ip_checksum_reported() {
    let sip = [10, 0, 0, 1];
    let dip = [10, 0, 0, 2];
    let seg = tcp_v4(sip, dip, 40000, 50000, 1, 0, PSH | ACK, b"x");
    let mut ip = ipv4_full(sip, dip, 6, &seg, 0x1111, 0x4000, &[]);
    ip[10] ^= 0xff; // corrupt the header checksum field
    let frame = eth(ETHERTYPE_IPV4, &ip);

    let (pkts, _state) = run_frames(&[raw(1, frame)]);
    let p = &pkts[0];
    assert_eq!(u64_field(p, "ip.checksum.status"), 0);
    assert!(p
        .expert
        .iter()
        .any(|e| e.message == "Bad IP checksum" && e.severity == Severity::Warn));
    // The rest of the chain still parses; the TCP checksum is computed independently.
    assert!(p.has_protocol("tcp"));
    assert_eq!(u64_field(p, "tcp.checksum.status"), 1);
}

#[test]
fn bad_tcp_checksum_reported() {
    let sip = [10, 0, 0, 1];
    let dip = [10, 0, 0, 2];
    let mut seg = tcp_v4(sip, dip, 40000, 50000, 1, 0, PSH | ACK, b"payload");
    seg[16] ^= 0xff; // corrupt checksum field
    let frame = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 6, &seg));

    let (pkts, _state) = run_frames(&[raw(1, frame)]);
    let p = &pkts[0];
    assert_eq!(u64_field(p, "tcp.checksum.status"), 0);
    assert!(p
        .expert
        .iter()
        .any(|e| e.message == "Bad TCP checksum" && e.severity == Severity::Warn));
    assert_eq!(p.consumed, p.meta.captured_len as usize);
}

// ---------------------------------------------------------------------------
// UDP
// ---------------------------------------------------------------------------

#[test]
fn udp_dns_dispatch_reaches_layer_and_tiles() {
    let sip = [10, 0, 0, 5];
    let dip = [8, 8, 8, 8];
    // Minimal DNS query: id=0x1234, flags=0x0100 (RD), qdcount=1, "example.com" A IN.
    let mut dns = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    dns.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
    dns.extend_from_slice(&[0, 1, 0, 1]);
    let dgram = udp_v4(sip, dip, 51234, 53, &dns);
    let frame = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 17, &dgram));

    let (pkts, _state) = run_frames(&[raw(1, frame.clone())]);
    let p = &pkts[0];
    assert_eq!(u64_field(p, "udp.srcport"), 51234);
    assert_eq!(u64_field(p, "udp.dstport"), 53);
    assert_eq!(u64_field(p, "udp.length"), (8 + dns.len()) as u64);
    assert_eq!(u64_field(p, "udp.checksum.status"), 1);
    assert_eq!(u64_field(p, "udp.stream"), 0);
    // Port 53 payload must be handed to the DNS dissector (which may itself fall back to data).
    assert!(p.has_protocol("dns") || p.has_protocol("data"));
    assert_eq!(p.layers.last().unwrap().end, frame.len());
    assert_eq!(p.consumed, frame.len());
    // UDP base Info is only used when the app dissector did not override it.
    if p.has_protocol("dns") && p.info.starts_with("51234") {
        assert_eq!(p.info, format!("51234 → 53 Len={}", dns.len()));
    }
}

#[test]
fn udp_zero_checksum_unverified_and_plain_port_is_data() {
    let sip = [10, 0, 0, 5];
    let dip = [10, 0, 0, 6];
    let mut dgram = udp_v4(sip, dip, 40000, 50000, b"abcd");
    dgram[6] = 0; // sender left checksum as 0 → unverified
    dgram[7] = 0;
    let frame = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 17, &dgram));

    let (pkts, _state) = run_frames(&[raw(1, frame.clone())]);
    let p = &pkts[0];
    assert_eq!(u64_field(p, "udp.checksum.status"), 2);
    assert_eq!(u64_field(p, "udp.length"), 12);
    assert_eq!(u64_field(p, "udp.stream"), 0);
    assert_eq!(protos(p), vec!["frame", "eth", "ip", "udp", "data"]);
    assert_eq!(p.info, "40000 → 50000 Len=4");
    assert_eq!(p.layers.last().unwrap().end, frame.len());
    assert_eq!(p.consumed, frame.len());
}

// ---------------------------------------------------------------------------
// IPv6 / ICMPv6
// ---------------------------------------------------------------------------

#[test]
fn ipv6_tcp() {
    let payload = b"abcdef";
    let seg = tcp_v6(V6_SRC, V6_DST, 40000, 50000, 1, 0, PSH | ACK, payload);
    let frame = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 6, &seg, 0x2a, 0x12345));

    let (pkts, _state) = run_frames(&[raw(1, frame.clone())]);
    let p = &pkts[0];
    assert_eq!(u64_field(p, "ipv6.version"), 6);
    assert_eq!(u64_field(p, "ipv6.tclass"), 0x2a);
    assert_eq!(u64_field(p, "ipv6.flow"), 0x12345);
    assert_eq!(u64_field(p, "ipv6.plen"), seg.len() as u64);
    assert_eq!(u64_field(p, "ipv6.nxt"), 6);
    assert_eq!(u64_field(p, "ipv6.hlim"), 64);
    assert_eq!(p.display("ipv6.src"), Some("2001:db8:0:0:0:0:0:1"));
    assert_eq!(p.display("ipv6.dst"), Some("2001:db8:0:0:0:0:0:22"));

    assert_eq!(u64_field(p, "tcp.srcport"), 40000);
    assert_eq!(u64_field(p, "tcp.dstport"), 50000);
    assert_eq!(u64_field(p, "tcp.seq"), 1);
    assert_eq!(u64_field(p, "tcp.checksum.status"), 1);
    assert_eq!(u64_field(p, "tcp.stream"), 0);
    assert_eq!(protos(p), vec!["frame", "eth", "ipv6", "tcp", "data"]);
    assert_eq!(p.layers.last().unwrap().end, frame.len());
    assert_eq!(p.consumed, frame.len());
}

#[test]
fn ipv6_icmpv6_echo_and_neighbor_solicitation() {
    let echo_payload = [128u8, 0, 0x12, 0x34, 0x00, 0x01, 0x00, 0x02, 1, 2, 3, 4];
    let frame = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 58, &echo_payload, 0, 0));
    let (pkts, _state) = run_frames(&[raw(1, frame.clone())]);
    let p = &pkts[0];
    assert_eq!(u64_field(p, "icmpv6.type"), 128);
    assert_eq!(u64_field(p, "icmpv6.code"), 0);
    assert_eq!(protos(p), vec!["frame", "eth", "ipv6", "icmpv6"]);
    assert_eq!(p.info, "Echo (ping) request");
    assert_eq!(p.layers.last().unwrap().end, frame.len());
    assert_eq!(p.consumed, frame.len());

    let ns = [135u8, 0, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0];
    let frame_ns = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 58, &ns, 0, 0));
    let (pkts2, _state2) = run_frames(&[raw(1, frame_ns.clone())]);
    let p2 = &pkts2[0];
    assert_eq!(u64_field(p2, "icmpv6.type"), 135);
    assert_eq!(p2.info, "Neighbor Solicitation");
    assert_eq!(p2.consumed, frame_ns.len());
}

// ---------------------------------------------------------------------------
// ICMPv4
// ---------------------------------------------------------------------------

#[test]
fn icmp_echo_request_reply_and_unreachable() {
    let sip = [10, 0, 0, 1];
    let dip = [10, 0, 0, 2];

    let req = eth(
        ETHERTYPE_IPV4,
        &ipv4(sip, dip, 1, &icmp_echo(8, 0x0001, 1, b"abcd")),
    );
    let (pkts, _state) = run_frames(&[raw(1, req.clone())]);
    let p = &pkts[0];
    assert_eq!(u64_field(p, "icmp.type"), 8);
    assert_eq!(u64_field(p, "icmp.code"), 0);
    assert_eq!(u64_field(p, "icmp.ident"), 1);
    assert_eq!(u64_field(p, "icmp.seq"), 1);
    assert!(p.display("icmp.checksum").unwrap().starts_with("0x"));
    assert_eq!(p.info, "Echo (ping) request  id=0x0001, seq=1/256");
    assert_eq!(protos(p), vec!["frame", "eth", "ip", "icmp"]);
    assert_eq!(p.layers.last().unwrap().protocol, "icmp");
    assert_eq!(p.layers.last().unwrap().end, req.len());
    assert_eq!(p.consumed, req.len());

    let rep = eth(
        ETHERTYPE_IPV4,
        &ipv4(dip, sip, 1, &icmp_echo(0, 0x0001, 1, b"abcd")),
    );
    let (pkts2, _state2) = run_frames(&[raw(1, rep)]);
    let p2 = &pkts2[0];
    assert_eq!(u64_field(p2, "icmp.type"), 0);
    assert_eq!(p2.info, "Echo (ping) reply  id=0x0001, seq=1/256");

    let unreach_bytes = icmp_message(3, 3, [0, 0, 0, 0], &[0u8; 20]);
    let unreach = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 1, &unreach_bytes));
    let (pkts3, _state3) = run_frames(&[raw(1, unreach)]);
    let p3 = &pkts3[0];
    assert_eq!(p3.info, "Destination unreachable (code 3)");
    assert!(p3.field("icmp.ident").is_none());
}

// ---------------------------------------------------------------------------
// TCP flow analysis
// ---------------------------------------------------------------------------

#[test]
fn tcp_retransmission_detected() {
    let sip = [10, 0, 0, 1];
    let dip = [10, 0, 0, 2];
    let payload = b"retransmit-me";
    let seg1 = tcp_v4(sip, dip, 40000, 50000, 1000, 0, PSH | ACK, payload);
    let f1 = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 6, &seg1));
    let seg2 = tcp_v4(sip, dip, 40000, 50000, 1000, 0, PSH | ACK, payload);
    let f2 = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 6, &seg2));

    let (pkts, state) = run_frames(&[raw(1, f1), raw(2, f2)]);
    assert!(pkts[0].field("tcp.analysis.retransmission").is_none());
    assert_eq!(u64_field(&pkts[0], "tcp.stream"), 0);
    assert_eq!(u64_field(&pkts[1], "tcp.stream"), 0);
    assert_eq!(
        pkts[1].field("tcp.analysis.retransmission").unwrap().value,
        FieldValue::Bool(true)
    );
    assert!(pkts[1]
        .expert
        .iter()
        .any(|e| e.message == "TCP Retransmission" && e.severity == Severity::Warn));
    assert!(!pkts[1]
        .expert
        .iter()
        .any(|e| e.message == "TCP Out-of-Order"));
    assert_eq!(state.flows.flows().len(), 1);
    assert_eq!(state.flows.flows()[0].frames, vec![1, 2]);
}

#[test]
fn tcp_out_of_order_detected() {
    let sip = [10, 0, 0, 1];
    let dip = [10, 0, 0, 2];
    let seg1 = tcp_v4(sip, dip, 40000, 50000, 1000, 0, PSH | ACK, b"0123456789");
    let f1 = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 6, &seg1));
    // Leaves a 10-byte gap after seq 1000+10.
    let seg2 = tcp_v4(sip, dip, 40000, 50000, 1020, 0, PSH | ACK, b"later");
    let f2 = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 6, &seg2));

    let (pkts, _state) = run_frames(&[raw(1, f1), raw(2, f2)]);
    assert!(pkts[1].field("tcp.analysis.retransmission").is_none());
    assert!(pkts[1]
        .expert
        .iter()
        .any(|e| e.message == "TCP Out-of-Order" && e.severity == Severity::Note));
    assert_eq!(u64_field(&pkts[1], "tcp.stream"), 0);
    assert!(pkts[1].has_protocol("tcp"));
}

#[test]
fn tcp_port_53_noted_not_dissected() {
    let sip = [10, 0, 0, 1];
    let dip = [10, 0, 0, 2];
    let dns_payload = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let seg = tcp_v4(sip, dip, 40000, 53, 1, 0, PSH | ACK, &dns_payload);
    let frame = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 6, &seg));

    let (pkts, _state) = run_frames(&[raw(1, frame.clone())]);
    let p = &pkts[0];
    assert!(p.has_protocol("tcp"));
    assert!(!p.has_protocol("dns"));
    assert!(p.has_protocol("data"));
    assert!(p
        .expert
        .iter()
        .any(|e| e.message == "TCP DNS not dissected in v1" && e.severity == Severity::Note));
    assert_eq!(p.consumed, frame.len());
}

// ---------------------------------------------------------------------------
// Truncation / malformed handling
// ---------------------------------------------------------------------------

#[test]
fn truncated_headers_never_panic() {
    let sip = [10, 0, 0, 1];
    let dip = [10, 0, 0, 2];

    let tcp_full = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 6, &tcp_v4(sip, dip, 40000, 50000, 1, 0, ACK, b"xyz")));
    let udp_full = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 17, &udp_v4(sip, dip, 40000, 50000, b"1234")));
    let icmp_full = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 1, &icmp_echo(8, 1, 1, b"x")));
    let icmp6_full = eth(ETHERTYPE_IPV6, &ipv6(V6_SRC, V6_DST, 58, &[128, 0, 0, 0, 0, 1, 0, 1], 0, 0));
    let arp_full = eth(ETHERTYPE_ARP, &arp_packet(1, SRC_MAC, sip, [0; 6], dip));
    let vlan_full = eth(
        ETHERTYPE_VLAN,
        &{
            let mut v = Vec::new();
            v.extend_from_slice(&100u16.to_be_bytes());
            v.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            v.extend_from_slice(&ipv4(sip, dip, 17, &udp_v4(sip, dip, 40000, 50000, b"1234")));
            v
        },
    );

    let cases: Vec<Vec<u8>> = vec![
        vec![],                                // 0: empty frame
        vec![0x02, 0x00, 0x00],                // 1: 3-byte Ethernet
        tcp_full[..13].to_vec(),               // 2: Ethernet header cut short
        tcp_full[..20].to_vec(),               // 3: IPv4 header cut short (6 bytes)
        tcp_full[..14 + 19].to_vec(),          // 4: IPv4 header one byte short
        tcp_full[..14 + 20 + 9].to_vec(),      // 5: TCP header cut short
        udp_full[..14 + 20 + 5].to_vec(),      // 6: UDP header cut short
        icmp_full[..14 + 20 + 4].to_vec(),     // 7: ICMP header cut short
        icmp6_full[..14 + 30].to_vec(),        // 8: IPv6 header cut short
        arp_full[..14 + 20].to_vec(),          // 9: ARP payload cut short
        vlan_full[..14 + 2].to_vec(),          // 10: VLAN tag cut short
        tcp_full[..14 + 20 + 3].to_vec(),      // 11: TCP header cut short (3 bytes)
    ];

    let raws: Vec<RawFrame> = cases
        .into_iter()
        .enumerate()
        .map(|(i, data)| raw(i as u32 + 1, data))
        .collect();
    let (pkts, _state) = run_frames(&raws);

    for p in &pkts {
        assert_eq!(p.consumed, p.meta.captured_len as usize);
    }
    // Truncated L4/L2 headers must not produce partial protocol layers.
    assert!(!pkts[5].has_protocol("tcp"));
    assert!(!pkts[6].has_protocol("udp"));
    assert!(!pkts[7].has_protocol("icmp"));
    assert!(!pkts[8].has_protocol("ipv6"));
    assert!(!pkts[9].has_protocol("arp"));
    assert!(!pkts[10].has_protocol("vlan"));
    assert!(!pkts[11].has_protocol("tcp"));
    // Every malformed case is flagged with an Error expert.
    for idx in [1usize, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11] {
        assert!(
            pkts[idx]
                .expert
                .iter()
                .any(|e| e.severity == Severity::Error),
            "case {}: expected an Error expert, got {:?}",
            idx,
            pkts[idx].expert
        );
    }
    // Unsupported ARP htype/ptype falls through to data with a Note expert.
    let mut weird_arp = arp_packet(1, SRC_MAC, sip, [0; 6], dip);
    weird_arp[0..2].copy_from_slice(&2u16.to_be_bytes()); // htype = 2 (not Ethernet)
    let frame = eth(ETHERTYPE_ARP, &weird_arp);
    let (pkts2, _state2) = run_frames(&[raw(1, frame.clone())]);
    let p2 = &pkts2[0];
    assert!(!p2.has_protocol("arp"));
    assert!(p2.has_protocol("data"));
    assert!(p2.expert.iter().any(|e| e.severity == Severity::Note));
    assert_eq!(p2.consumed, frame.len());

    // Unsupported IPv4 protocol number → data layer after ip.
    let other_proto = eth(ETHERTYPE_IPV4, &ipv4(sip, dip, 47, b"gre-ish"));
    let (pkts3, _state3) = run_frames(&[raw(1, other_proto.clone())]);
    let p3 = &pkts3[0];
    assert_eq!(protos(p3), vec!["frame", "eth", "ip", "data"]);
    assert_eq!(p3.consumed, other_proto.len());
}
