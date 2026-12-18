//! M29: DTLS handshake fragment reassembly across records/packets, keyed by
//! (src ip, dst ip, src port, dst port, message_seq).

use md5::{Digest, Md5};
use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::dissect::{dtls, Ctx, DissectorState, PacketBuilder};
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

fn udp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp = udp_v4(src, dst, sport, dport, payload);
    let ip = ipv4(src, dst, 17, &udp);
    let mut v = Vec::new();
    v.extend_from_slice(&SERVER_MAC);
    v.extend_from_slice(&CLIENT_MAC);
    v.extend_from_slice(&0x0800u16.to_be_bytes());
    v.extend_from_slice(&ip);
    v
}

fn eth_ipv4_udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    udp_frame(CLIENT_IP, SERVER_IP, sport, dport, payload)
}

fn run_capture(frames: Vec<Vec<u8>>) -> Capture {
    let raws: Vec<RawFrame> = frames
        .into_iter()
        .enumerate()
        .map(|(i, f)| raw_frame(i as u32 + 1, f))
        .collect();
    let cap = Capture::from_raw("dtls-reasm-test".into(), raws);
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

fn is_lower_hex32(s: &str) -> bool {
    s.len() == 32 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

fn md5_hex(s: &str) -> String {
    let d = Md5::digest(s.as_bytes());
    d.iter().map(|b| format!("{:02x}", b)).collect()
}

fn has_note(p: &Packet, needle: &str) -> bool {
    p.expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains(needle))
}

// ---------------- DTLS builders ----------------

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

fn dtls_client_hello_body_sni(sni_host: &str) -> Vec<u8> {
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

    // SNI
    let mut sni = Vec::new();
    sni.extend_from_slice(&((sni_host.len() + 3) as u16).to_be_bytes());
    sni.push(0x00); // host_name
    sni.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
    sni.extend_from_slice(sni_host.as_bytes());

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

fn dtls_client_hello_body() -> Vec<u8> {
    dtls_client_hello_body_sni("example.com")
}

fn frag_record(
    total_len: usize,
    msg_seq: u16,
    frag_off: usize,
    fragment: &[u8],
    rec_seq: u64,
) -> Vec<u8> {
    let hs = dtls_handshake(1, total_len, msg_seq, frag_off, fragment);
    dtls_record(22, 0xfefd, 0, rec_seq, &hs)
}

// Expected JA3 for the default ClientHello above (same formula as TLS).
fn expected_ja3() -> String {
    md5_hex("65277,49199-49200-52392,0-16-10-11,29-23,0")
}

// ---------------- tests ----------------

#[test]
fn dtls_fragmented_client_hello_reassembled_across_packets() {
    let body = dtls_client_hello_body();
    let n = body.len();
    let cuts = [(0, 20), (20, 65), (65, n)];
    let mut frames = Vec::new();
    for (i, &(s, e)) in cuts.iter().enumerate() {
        let rec = frag_record(n, 0, s, &body[s..e], i as u64 + 1);
        frames.push(eth_ipv4_udp(50000, 5684, &rec));
    }
    let cap = run_capture(frames);
    assert_eq!(cap.frames.len(), 3);

    // Incomplete fragments: type visible, no SNI/JA3, Note only.
    for idx in 0..2 {
        let f = &cap.frames[idx];
        assert_eq!(f.field("dtls.handshake.type").unwrap().value, FieldValue::U64(1));
        assert_eq!(f.display("dtls.handshake.extensions_server_name"), None);
        assert_eq!(f.display("dtls.handshake.ja3"), None);
        assert!(has_note(f, "fragmented"), "expert: {:?}", f.expert);
    }

    // Completing frame carries the reassembled ClientHello fields.
    let f3 = &cap.frames[2];
    assert_eq!(
        f3.field("dtls.handshake.type").unwrap().value,
        FieldValue::U64(1)
    );
    assert_eq!(
        f3.display("dtls.handshake.extensions_server_name"),
        Some("example.com")
    );
    assert_eq!(
        f3.display("dtls.handshake.extensions_alpn_str"),
        Some("h2,http/1.1")
    );
    let ja3 = f3.display("dtls.handshake.ja3").expect("ja3");
    assert!(is_lower_hex32(ja3));
    assert_eq!(ja3, expected_ja3());
    assert_eq!(f3.info, "Client Hello (SNI=example.com)");
}

#[test]
fn dtls_out_of_order_fragments_and_multi_record_datagram() {
    let body = dtls_client_hello_body();
    let n = body.len();
    // Frame 1: middle fragment (offset 20..65).
    let f1 = eth_ipv4_udp(
        50000,
        5684,
        &frag_record(n, 0, 20, &body[20..65], 2),
    );
    // Frame 2: first and last fragments as two DTLS records in one datagram.
    let mut datagram = frag_record(n, 0, 0, &body[0..20], 3);
    datagram.extend_from_slice(&frag_record(n, 0, 65, &body[65..n], 4));
    let f2 = eth_ipv4_udp(50000, 5684, &datagram);

    let cap = run_capture(vec![f1, f2]);
    assert_eq!(cap.frames.len(), 2);
    assert_eq!(
        cap.frames[0].display("dtls.handshake.extensions_server_name"),
        None
    );
    assert!(has_note(&cap.frames[0], "fragmented"));

    // Frame 2 has two handshake records; the second completes the message.
    let c2 = &cap.frames[1];
    assert_eq!(c2.fields("dtls.record.content_type").count(), 2);
    assert_eq!(
        c2.display("dtls.handshake.extensions_server_name"),
        Some("example.com")
    );
    assert_eq!(c2.display("dtls.handshake.ja3"), Some(expected_ja3().as_str()));
}

#[test]
fn dtls_interleaved_flows_do_not_mix() {
    let body_a = dtls_client_hello_body_sni("a.example.com");
    let body_b = dtls_client_hello_body_sni("b.example.com");
    let (na, nb) = (body_a.len(), body_b.len());

    let ip_a_c = [10, 0, 0, 1];
    let ip_a_s = [10, 0, 0, 2];
    let ip_b_c = [10, 0, 0, 3];
    let ip_b_s = [10, 0, 0, 4];

    // Flow A: split after 18 bytes.
    let a1 = udp_frame(ip_a_c, ip_a_s, 50000, 5684, &frag_record(na, 0, 0, &body_a[..18], 1));
    let a2 = udp_frame(
        ip_a_c,
        ip_a_s,
        50000,
        5684,
        &frag_record(na, 0, 18, &body_a[18..], 2),
    );
    // Flow B: split after 30 bytes, delivered out of order relative to A.
    let b1 = udp_frame(ip_b_c, ip_b_s, 50001, 5684, &frag_record(nb, 0, 0, &body_b[..30], 1));
    let b2 = udp_frame(
        ip_b_c,
        ip_b_s,
        50001,
        5684,
        &frag_record(nb, 0, 30, &body_b[30..], 2),
    );

    let cap = run_capture(vec![a1, b1, a2, b2]);
    assert_eq!(cap.frames.len(), 4);
    assert_eq!(
        cap.frames[0].display("dtls.handshake.extensions_server_name"),
        None
    );
    assert_eq!(
        cap.frames[1].display("dtls.handshake.extensions_server_name"),
        None
    );
    assert_eq!(
        cap.frames[2].display("dtls.handshake.extensions_server_name"),
        Some("a.example.com")
    );
    assert_eq!(
        cap.frames[3].display("dtls.handshake.extensions_server_name"),
        Some("b.example.com")
    );

    // Same IP pair, different client port: also keyed separately.
    let body_c = dtls_client_hello_body_sni("c.example.com");
    let body_d = dtls_client_hello_body_sni("d.example.com");
    let (nc, nd) = (body_c.len(), body_d.len());
    let c_flow_1 = udp_frame(
        ip_a_c,
        ip_a_s,
        50000,
        5684,
        &frag_record(nc, 0, 0, &body_c[..25], 1),
    );
    let d_flow_1 = udp_frame(
        ip_a_c,
        ip_a_s,
        50002,
        5684,
        &frag_record(nd, 0, 0, &body_d[..30], 1),
    );
    let d_flow_2 = udp_frame(
        ip_a_c,
        ip_a_s,
        50002,
        5684,
        &frag_record(nd, 0, 30, &body_d[30..], 2),
    );
    let c_flow_2 = udp_frame(
        ip_a_c,
        ip_a_s,
        50000,
        5684,
        &frag_record(nc, 0, 25, &body_c[25..], 2),
    );
    let cap2 = run_capture(vec![c_flow_1, d_flow_1, d_flow_2, c_flow_2]);
    // D completed on its own frame despite C's overlapping fragment.
    assert_eq!(
        cap2.frames[2].display("dtls.handshake.extensions_server_name"),
        Some("d.example.com")
    );
    // C completes on frame 4 regardless of D's interleaved fragments.
    assert_eq!(
        cap2.frames[3].display("dtls.handshake.extensions_server_name"),
        Some("c.example.com")
    );
}

#[test]
fn dtls_incomplete_and_invalid_fragments_do_not_panic() {
    let body = dtls_client_hello_body();
    let n = body.len();

    // Only the first fragment (offset 0, partial): incomplete, no SNI/JA3.
    let rec = frag_record(n, 0, 0, &body[..20], 1);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert_eq!(pkt.field("dtls.handshake.type").unwrap().value, FieldValue::U64(1));
    assert_eq!(pkt.display("dtls.handshake.extensions_server_name"), None);
    assert_eq!(pkt.display("dtls.handshake.ja3"), None);
    assert!(has_note(&pkt, "fragmented"));
    assert_eq!(pkt.info, "Client Hello (fragmented)");

    // Tail-only fragment (offset 16): same incomplete behavior as before.
    let hs = dtls_handshake(1, n, 0, 16, &body[16..]);
    let rec = dtls_record(22, 0xfefd, 0, 1, &hs);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert_eq!(pkt.display("dtls.handshake.extensions_server_name"), None);
    assert_eq!(pkt.display("dtls.handshake.ja3"), None);
    assert!(has_note(&pkt, "fragmented"));
    assert_eq!(pkt.info, "Client Hello (fragmented)");

    // Missing fragment in the middle: two of three fragments, never completes.
    let mut frames = vec![
        eth_ipv4_udp(50000, 5684, &frag_record(n, 0, 0, &body[..20], 1)),
        eth_ipv4_udp(50000, 5684, &frag_record(n, 0, 65, &body[65..], 3)),
    ];
    let cap = run_capture(frames.drain(..).collect());
    for f in &cap.frames {
        assert_eq!(f.display("dtls.handshake.extensions_server_name"), None);
        assert!(has_note(f, "fragmented"));
    }

    // Fragment range beyond message length: rejected with a Note, no panic.
    let bad = dtls_handshake(1, 10, 0, 8, &body[..16]);
    let rec = dtls_record(22, 0xfefd, 0, 1, &bad);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert!(has_note(&pkt, "fragment invalid"), "expert: {:?}", pkt.expert);
    assert_eq!(pkt.display("dtls.handshake.extensions_server_name"), None);

    // Oversized message (> 16 KiB cap): rejected, no large allocation/panic.
    let big = dtls_handshake(1, 20_000, 0, 0, &body[..16]);
    let rec = dtls_record(22, 0xfefd, 0, 1, &big);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert!(has_note(&pkt, "fragment invalid"), "expert: {:?}", pkt.expert);

    // Truncated handshake fragment inside record: existing Note behavior.
    let mut hs = dtls_handshake(1, 200, 0, 0, &body);
    hs.truncate(40);
    let rec = dtls_record(22, 0xfefd, 0, 1, &hs);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert!(pkt.has_protocol("dtls"));
    assert!(has_note(&pkt, "truncated"));
}

#[test]
fn dtls_unfragmented_client_hello_unchanged() {
    let body = dtls_client_hello_body();
    let hs = dtls_handshake(1, body.len(), 0, 0, &body);
    let rec = dtls_record(22, 0xfefd, 0, 1, &hs);
    let pkt = run_dissect(&rec, 0, dtls::dissect);
    assert_eq!(
        pkt.display("dtls.handshake.extensions_server_name"),
        Some("example.com")
    );
    assert_eq!(pkt.display("dtls.handshake.ja3"), Some(expected_ja3().as_str()));
    assert_eq!(pkt.info, "Client Hello (SNI=example.com)");
    assert!(!has_note(&pkt, "fragmented"));
}
