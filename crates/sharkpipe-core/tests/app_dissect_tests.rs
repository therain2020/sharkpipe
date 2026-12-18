use md5::{Digest, Md5};
use sharkpipe_core::dissect::{dhcp, dns, http, ntp, ssh, tls, Ctx, DissectorState, PacketBuilder};
use sharkpipe_core::types::{FieldValue, FrameMeta, Packet, Severity};

const PREFIX: usize = 14;

fn frame_with_prefix(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; PREFIX];
    v.extend_from_slice(payload);
    v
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

macro_rules! build_pkt {
    ($frame:ident, $off:ident, $state:ident, $call:expr) => {{
        let mut b = PacketBuilder::new();
        let mut ctx = Ctx {
            frame_number: 1,
            frame_len: $frame.len(),
            ts: 0.0,
            state: &mut $state,
        };
        $call(&mut ctx, &$frame, $off, &mut b);
        b.finish(make_meta($frame.len()))
    }};
}

fn assert_covers(pkt: &Packet, off: usize, end: usize) {
    assert!(!pkt.layers.is_empty(), "no layers emitted");
    for l in &pkt.layers {
        assert_eq!(l.start, off, "layer {} start", l.protocol);
        assert_eq!(l.end, end, "layer {} end", l.protocol);
    }
}

fn is_lower_hex32(s: &str) -> bool {
    s.len() == 32 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

// ---------------- DNS ----------------

fn dns_name(n: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for part in n.split('.') {
        v.push(part.len() as u8);
        v.extend_from_slice(part.as_bytes());
    }
    v.push(0);
    v
}

fn dns_qname_only(name: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&dns_name(name));
    q.extend_from_slice(&1u16.to_be_bytes()); // A
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    q
}

fn dns_query_payload() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&0x1a2bu16.to_be_bytes()); // id
    p.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: query, RD
    p.extend_from_slice(&1u16.to_be_bytes()); // qd
    p.extend_from_slice(&0u16.to_be_bytes()); // an
    p.extend_from_slice(&0u16.to_be_bytes()); // ns
    p.extend_from_slice(&0u16.to_be_bytes()); // ar
    p.extend_from_slice(&dns_qname_only("example.com"));
    p
}

fn dns_response_payload(flags: u16, ancount: u16) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&0x1a2bu16.to_be_bytes());
    p.extend_from_slice(&flags.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes()); // qd
    p.extend_from_slice(&ancount.to_be_bytes()); // an
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&dns_qname_only("example.com"));
    if ancount > 0 {
        // name pointer to offset 12 (0xc00c)
        p.push(0xc0);
        p.push(0x0c);
        p.extend_from_slice(&1u16.to_be_bytes()); // A
        p.extend_from_slice(&1u16.to_be_bytes()); // IN
        p.extend_from_slice(&300u32.to_be_bytes()); // TTL
        p.extend_from_slice(&4u16.to_be_bytes()); // rdlength
        p.extend_from_slice(&[93, 184, 216, 34]);
    }
    p
}

#[test]
fn dns_query_basic() {
    let payload = dns_query_payload();
    let frame = frame_with_prefix(&payload);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, dns::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.field("dns.id").unwrap().value, FieldValue::U64(0x1a2b));
    assert_eq!(
        pkt.field("dns.flags.response").unwrap().value,
        FieldValue::Bool(false)
    );
    assert_eq!(pkt.field("dns.flags.opcode").unwrap().value, FieldValue::U64(0));
    assert_eq!(pkt.field("dns.flags.rcode").unwrap().value, FieldValue::U64(0));
    assert_eq!(pkt.field("dns.count.queries").unwrap().value, FieldValue::U64(1));
    assert_eq!(pkt.field("dns.count.answers").unwrap().value, FieldValue::U64(0));
    assert_eq!(pkt.display("dns.qry.name"), Some("example.com"));
    assert_eq!(pkt.field("dns.qry.type").unwrap().value, FieldValue::U64(1));
    assert_eq!(pkt.field("dns.qry.class").unwrap().value, FieldValue::U64(1));
    assert_eq!(pkt.info, "Standard query 0x1a2b A example.com");
}

#[test]
fn dns_response_a_record_compression() {
    let payload = dns_response_payload(0x8180, 1);
    let frame = frame_with_prefix(&payload);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, dns::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(
        pkt.field("dns.flags.response").unwrap().value,
        FieldValue::Bool(true)
    );
    assert_eq!(pkt.display("dns.qry.name"), Some("example.com"));
    assert_eq!(pkt.display("dns.a"), Some("93.184.216.34"));
    assert_eq!(
        pkt.info,
        "Standard query response 0x1a2b A example.com A 93.184.216.34"
    );
}

#[test]
fn dns_nxdomain() {
    let payload = dns_response_payload(0x8183, 0);
    let frame = frame_with_prefix(&payload);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, dns::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.field("dns.flags.rcode").unwrap().value, FieldValue::U64(3));
    assert!(pkt.info.contains("response 0x1a2b"), "info: {}", pkt.info);
    assert!(pkt.info.contains("NXDOMAIN"), "info: {}", pkt.info);
}

#[test]
fn dns_cname_and_aaaa() {
    // Response with CNAME answer and AAAA answer (uncompressed rdata names)
    let mut p = Vec::new();
    p.extend_from_slice(&0x2222u16.to_be_bytes());
    p.extend_from_slice(&0x8180u16.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&2u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&dns_qname_only("www.example.com"));
    // CNAME answer
    p.extend_from_slice(&[0xc0, 0x0c]);
    p.extend_from_slice(&5u16.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&60u32.to_be_bytes());
    let target = dns_name("example.com");
    p.extend_from_slice(&(target.len() as u16).to_be_bytes());
    p.extend_from_slice(&target);
    // AAAA answer
    p.extend_from_slice(&[0xc0, 0x0c]);
    p.extend_from_slice(&28u16.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&60u32.to_be_bytes());
    p.extend_from_slice(&16u16.to_be_bytes());
    p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]);
    let frame = frame_with_prefix(&p);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, dns::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.display("dns.cname"), Some("example.com"));
    assert_eq!(pkt.display("dns.aaaa"), Some("2001:db8::1"));
}

#[test]
fn dns_pointer_loop_malformed_no_panic() {
    // qdcount=1, then a compression pointer pointing to itself (offset 12)
    let mut p = vec![0u8; 12];
    p[4..6].copy_from_slice(&1u16.to_be_bytes());
    p.push(0xc0);
    p.push(0x0c);
    let frame = frame_with_prefix(&p);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, dns::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("truncated/malformed")));
}

#[test]
fn dns_truncated_falls_back_to_data() {
    let frame = frame_with_prefix(&[1, 2, 3, 4, 5]);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, dns::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert!(pkt.has_protocol("data"));
}

// ---------------- DHCP ----------------

fn dhcp_discover_payload() -> Vec<u8> {
    let mut d = vec![0u8; 240];
    d[0] = 1; // bootrequest
    d[1] = 1; // ethernet
    d[2] = 6; // hlen
    d[4..8].copy_from_slice(&0x12345678u32.to_be_bytes());
    d[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    d[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    // options
    d.extend_from_slice(&[53, 1, 1]); // DHCP Discover
    d.extend_from_slice(&[12, 3]);
    d.extend_from_slice(b"pc1"); // hostname
    d.extend_from_slice(&[50, 4, 192, 168, 1, 50]); // requested IP
    d.extend_from_slice(&[51, 4, 0, 0, 0x0e, 0x10]); // lease 3600
    d.extend_from_slice(&[54, 4, 192, 168, 1, 1]); // server id
    d.push(255);
    d
}

#[test]
fn dhcp_discover() {
    let payload = dhcp_discover_payload();
    let frame = frame_with_prefix(&payload);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, dhcp::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.field("dhcp.option.dhcp").unwrap().value, FieldValue::U64(1));
    assert_eq!(pkt.display("dhcp.hw.mac_addr"), Some("aa:bb:cc:dd:ee:ff"));
    assert_eq!(pkt.display("dhcp.option.hostname"), Some("pc1"));
    assert_eq!(
        pkt.display("dhcp.option.requested_ip_address"),
        Some("192.168.1.50")
    );
    assert_eq!(
        pkt.field("dhcp.option.lease_time").unwrap().value,
        FieldValue::U64(3600)
    );
    assert_eq!(pkt.display("dhcp.option.dhcp_server_id"), Some("192.168.1.1"));
    assert_eq!(pkt.info, "DHCP Discover - Transaction ID 0x12345678");
}

#[test]
fn dhcp_offer_ack_and_truncated() {
    // Offer
    let mut d = vec![0u8; 240];
    d[0] = 2;
    d[2] = 6;
    d[16..20].copy_from_slice(&[10, 0, 0, 5]); // yiaddr
    d[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    d.extend_from_slice(&[53, 1, 2, 255]);
    let frame = frame_with_prefix(&d);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, dhcp::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.field("dhcp.option.dhcp").unwrap().value, FieldValue::U64(2));
    assert_eq!(pkt.display("dhcp.ip.your"), Some("10.0.0.5"));
    assert_eq!(pkt.info, "DHCP Offer - Transaction ID 0x00000000");

    // Truncated option (claims length beyond end)
    let mut t = vec![0u8; 240];
    t[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    t.extend_from_slice(&[12, 100, b'x']);
    let frame = frame_with_prefix(&t);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, dhcp::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert!(pkt.expert.iter().any(|e| e.message.contains("truncated")));

    // Short payload -> data
    let frame = frame_with_prefix(&[0u8; 100]);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, dhcp::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert!(pkt.has_protocol("data"));
}

// ---------------- NTP ----------------

#[test]
fn ntp_client_packet() {
    let mut n = vec![0u8; 48];
    n[0] = 0x23; // LI=0, VN=4, Mode=3 (client)
    n[1] = 2; // stratum
    n[2] = 6; // poll
    n[3] = (-20i8) as u8; // precision
    n[4..8].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // rootdelay 1.0
    n[8..12].copy_from_slice(&0x0000_8000u32.to_be_bytes()); // rootdisp 0.5
    n[12..16].copy_from_slice(&[192, 168, 1, 1]); // refid -> IPv4
    let secs = 1_700_000_000u32 + 2_208_988_800u32;
    n[40..44].copy_from_slice(&secs.to_be_bytes());
    n[44..48].copy_from_slice(&0x8000_0000u32.to_be_bytes()); // 0.5 fraction
    let frame = frame_with_prefix(&n);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, ntp::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.field("ntp.flags.mode").unwrap().value, FieldValue::U64(3));
    assert_eq!(pkt.field("ntp.flags.version").unwrap().value, FieldValue::U64(4));
    assert_eq!(pkt.field("ntp.stratum").unwrap().value, FieldValue::U64(2));
    assert_eq!(pkt.field("ntp.ppoll").unwrap().value, FieldValue::U64(6));
    assert_eq!(pkt.field("ntp.poll").unwrap().value, FieldValue::U64(6));
    assert_eq!(pkt.field("ntp.ppoll").unwrap().display, "6");
    assert_eq!(pkt.field("ntp.precision").unwrap().display, "-20");
    assert_eq!(pkt.display("ntp.rootdelay"), Some("1.000000"));
    assert_eq!(pkt.display("ntp.rootdispersion"), Some("0.500000"));
    assert_eq!(pkt.display("ntp.refid"), Some("192.168.1.1"));
    assert_eq!(pkt.display("ntp.xmt"), Some("1700000000.500000"));
    assert_eq!(pkt.info, "NTP Version 4, client");
}

#[test]
fn ntp_stratum1_ascii_refid_and_short() {
    let mut n = vec![0u8; 48];
    n[0] = 0x24; // VN=4, mode=4 (server)
    n[1] = 1; // stratum 1
    n[12..16].copy_from_slice(b"GPS\0");
    let frame = frame_with_prefix(&n);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, ntp::dissect);
    assert_eq!(pkt.display("ntp.refid"), Some("GPS"));
    assert_eq!(pkt.info, "NTP Version 4, server");

    let frame = frame_with_prefix(&[0u8; 20]);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, ntp::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert!(pkt.has_protocol("data"));
}

// ---------------- TLS ----------------

fn tls_record(ctype: u8, version: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![ctype];
    v.extend_from_slice(&version.to_be_bytes());
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn handshake_msg(htype: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![htype];
    let l = body.len();
    v.push((l >> 16) as u8);
    v.push((l >> 8) as u8);
    v.push(l as u8);
    v.extend_from_slice(body);
    v
}

fn ext(etype: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&etype.to_be_bytes());
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    v
}

fn client_hello_body() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy version TLS 1.2
    b.extend_from_slice(&[0x55u8; 32]); // random
    b.push(0); // session id len
    let ciphers: [u16; 3] = [0x2a2a, 0x1301, 0x1302]; // includes GREASE
    b.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        b.extend_from_slice(&c.to_be_bytes());
    }
    b.extend_from_slice(&[1, 0]); // compression methods: null

    // SNI
    let mut sni = Vec::new();
    sni.extend_from_slice(&[0x00, 0x0e]); // list length 14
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

    // supported_versions: 0x0304, 0x0303
    let mut sv = vec![4u8];
    sv.extend_from_slice(&0x0304u16.to_be_bytes());
    sv.extend_from_slice(&0x0303u16.to_be_bytes());

    // supported_groups: 0x001d (x25519), 0x0017 (secp256r1)
    let mut groups = vec![0u8, 4];
    groups.extend_from_slice(&0x001du16.to_be_bytes());
    groups.extend_from_slice(&0x0017u16.to_be_bytes());

    // ec_point_formats: uncompressed
    let pf = vec![1u8, 0u8];

    let mut exts = Vec::new();
    exts.extend_from_slice(&ext(0x0000, &sni));
    exts.extend_from_slice(&ext(0x0010, &alpn));
    exts.extend_from_slice(&ext(0x002b, &sv));
    exts.extend_from_slice(&ext(0x000a, &groups));
    exts.extend_from_slice(&ext(0x000b, &pf));
    exts.extend_from_slice(&ext(0x1a1a, &[0u8, 0, 0, 0])); // GREASE extension

    b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    b.extend_from_slice(&exts);
    b
}

fn client_hello_record() -> Vec<u8> {
    let hs = handshake_msg(1, &client_hello_body());
    tls_record(22, 0x0301, &hs)
}

#[test]
fn tls_client_hello_fields_and_ja3() {
    let rec = client_hello_record();
    let frame = frame_with_prefix(&rec);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(
        frame,
        PREFIX,
        state,
        |ctx, frame, off, b| tls::dissect(ctx, frame, off, b, 0, false)
    );
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.field("tls.record.content_type").unwrap().value, FieldValue::U64(22));
    assert_eq!(pkt.display("tls.record.version"), Some("0x0301"));
    assert_eq!(
        pkt.field("tls.record.length").unwrap().value,
        FieldValue::U64((rec.len() - 5) as u64)
    );
    assert_eq!(pkt.field("tls.handshake.type").unwrap().value, FieldValue::U64(1));
    assert_eq!(pkt.display("tls.handshake.version"), Some("0x0303"));
    assert_eq!(pkt.display("tls.handshake.extensions_server_name"), Some("example.com"));
    assert_eq!(pkt.display("tls.handshake.alpn.protocols"), Some("h2,http/1.1"));
    assert_eq!(
        pkt.display("tls.handshake.supported_versions"),
        Some("0x0304,0x0303")
    );
    let ja3 = pkt.display("tls.handshake.ja3").expect("ja3 present").to_string();
    assert!(is_lower_hex32(&ja3), "ja3 not 32 hex chars: {}", ja3);

    // Verify exact JA3 (GREASE excluded from ciphers, extensions, groups)
    let ja3_str = "771,4865-4866,0-16-43-10-11,29-23,0";
    let expected = {
        let d = Md5::digest(ja3_str.as_bytes());
        d.iter().map(|b| format!("{:02x}", b)).collect::<String>()
    };
    assert_eq!(ja3, expected);
    assert_eq!(pkt.info, "Client Hello (SNI=example.com)");
}

#[test]
fn tls_client_hello_no_sni() {
    // Minimal ClientHello without extensions
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0u8; 32]);
    body.push(0); // session id
    body.extend_from_slice(&2u16.to_be_bytes()); // 1 cipher
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.extend_from_slice(&[1, 0]); // compression
    let rec = tls_record(22, 0x0301, &handshake_msg(1, &body));
    let frame = frame_with_prefix(&rec);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(
        frame,
        PREFIX,
        state,
        |ctx, frame, off, b| tls::dissect(ctx, frame, off, b, 0, false)
    );
    assert_eq!(pkt.display("tls.handshake.extensions_server_name"), None);
    assert!(is_lower_hex32(pkt.display("tls.handshake.ja3").unwrap()));
    assert_eq!(pkt.info, "Client Hello");
}

#[test]
fn tls_server_hello() {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy version
    body.extend_from_slice(&[0x11u8; 32]); // random
    body.push(0); // session id len
    body.extend_from_slice(&0x1301u16.to_be_bytes()); // cipher
    body.push(0); // compression
    let mut exts = Vec::new();
    exts.extend_from_slice(&ext(0x002b, &0x0304u16.to_be_bytes()));
    let mut alpn = Vec::new();
    alpn.extend_from_slice(&3u16.to_be_bytes());
    alpn.push(2);
    alpn.extend_from_slice(b"h2");
    exts.extend_from_slice(&ext(0x0010, &alpn));
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let rec = tls_record(22, 0x0303, &handshake_msg(2, &body));
    let frame = frame_with_prefix(&rec);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(
        frame,
        PREFIX,
        state,
        |ctx, frame, off, b| tls::dissect(ctx, frame, off, b, 0, false)
    );
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.field("tls.handshake.type").unwrap().value, FieldValue::U64(2));
    assert_eq!(pkt.display("tls.handshake.version"), Some("0x0304"));
    assert_eq!(pkt.display("tls.handshake.alpn.protocols"), Some("h2"));
    assert_eq!(pkt.info, "Server Hello");
}

#[test]
fn tls_application_data() {
    let rec = tls_record(23, 0x0303, &[0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6]);
    let frame = frame_with_prefix(&rec);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(
        frame,
        PREFIX,
        state,
        |ctx, frame, off, b| tls::dissect(ctx, frame, off, b, 0, false)
    );
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.field("tls.record.content_type").unwrap().value, FieldValue::U64(23));
    assert_eq!(pkt.display("tls.record.version"), Some("0x0303"));
    assert_eq!(pkt.field("tls.record.length").unwrap().value, FieldValue::U64(10));
    assert_eq!(pkt.field("tls.app_data.len").unwrap().value, FieldValue::U64(10));
    assert_eq!(pkt.info, "Application Data");
}

#[test]
fn tls_change_cipher_spec_and_alert() {
    let rec = tls_record(20, 0x0303, &[0x01]);
    let frame = frame_with_prefix(&rec);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(
        frame,
        PREFIX,
        state,
        |ctx, frame, off, b| tls::dissect(ctx, frame, off, b, 0, false)
    );
    assert_eq!(pkt.info, "Change Cipher Spec");

    let rec = tls_record(21, 0x0303, &[1, 0]);
    let frame = frame_with_prefix(&rec);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(
        frame,
        PREFIX,
        state,
        |ctx, frame, off, b| tls::dissect(ctx, frame, off, b, 0, false)
    );
    assert_eq!(pkt.info, "Alert");
}

#[test]
fn tls_client_hello_split_across_segments() {
    let rec = client_hello_record();
    let split = 11; // 5-byte header + 6 bytes of handshake
    let part1 = &rec[..split];
    let part2 = &rec[split..];

    let mut state = DissectorState::default();
    let stream = 7u32;

    // Segment 1: only partial record
    let f1 = part1.to_vec();
    let pkt1 = {
        let mut b = PacketBuilder::new();
        let mut ctx = Ctx {
            frame_number: 1,
            frame_len: f1.len(),
            ts: 0.0,
            state: &mut state,
        };
        tls::dissect(&mut ctx, &f1, 0, &mut b, stream, false);
        b.finish(make_meta(f1.len()))
    };
    assert_covers(&pkt1, 0, f1.len());
    assert_eq!(pkt1.display("tls.handshake.extensions_server_name"), None);
    assert!(pkt1
        .expert
        .iter()
        .any(|e| e.message.contains("incomplete")));

    // Segment 2: remainder completes the record
    let f2 = part2.to_vec();
    let pkt2 = {
        let mut b = PacketBuilder::new();
        let mut ctx = Ctx {
            frame_number: 2,
            frame_len: f2.len(),
            ts: 0.0,
            state: &mut state,
        };
        tls::dissect(&mut ctx, &f2, 0, &mut b, stream, false);
        b.finish(make_meta(f2.len()))
    };
    assert_covers(&pkt2, 0, f2.len());
    assert_eq!(
        pkt2.display("tls.handshake.extensions_server_name"),
        Some("example.com")
    );
    assert_eq!(pkt2.field("tls.handshake.type").unwrap().value, FieldValue::U64(1));
    assert!(is_lower_hex32(pkt2.display("tls.handshake.ja3").unwrap()));
    assert_eq!(pkt2.info, "Client Hello (SNI=example.com)");
    assert!(state.tls_buffers.is_empty());
}

#[test]
fn tls_malformed_length_and_tiny_payload() {
    // Record header claiming length 20000 (> 18432)
    let frame = frame_with_prefix(&[22, 0x03, 0x03, 0x4e, 0x20, 0, 0, 0]);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(
        frame,
        PREFIX,
        state,
        |ctx, frame, off, b| tls::dissect(ctx, frame, off, b, 0, false)
    );
    assert_covers(&pkt, PREFIX, frame.len());
    assert!(pkt.expert.iter().any(|e| e.message.contains("exceeds maximum")));
    assert_eq!(pkt.info, "TLS");

    // Tiny payload (< 5 bytes) still gets a tls layer and is buffered; no panic
    for len in [1usize, 2, 3, 4] {
        let payload: Vec<u8> = vec![0x16; len];
        let frame = frame_with_prefix(&payload);
        let mut state = DissectorState::default();
        let pkt = build_pkt!(
            frame,
            PREFIX,
            state,
            |ctx, frame, off, b| tls::dissect(ctx, frame, off, b, 0, false)
        );
        assert_covers(&pkt, PREFIX, frame.len());
    }
}

#[test]
fn tls_multiple_records_in_one_payload() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&client_hello_record());
    payload.extend_from_slice(&tls_record(23, 0x0303, &[1, 2, 3, 4]));
    payload.extend_from_slice(&tls_record(23, 0x0303, &[5, 6, 7, 8]));
    // trailing incomplete record header for next segment
    payload.extend_from_slice(&[22, 0x03, 0x03, 0x00]);

    let frame = frame_with_prefix(&payload);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(
        frame,
        PREFIX,
        state,
        |ctx, frame, off, b| tls::dissect(ctx, frame, off, b, 0, false)
    );
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.fields("tls.record.content_type").count(), 3);
    assert_eq!(pkt.fields("tls.app_data.len").count(), 2);
    assert_eq!(pkt.info, "Client Hello (SNI=example.com)");
}

// ---------------- HTTP ----------------

#[test]
fn http_get_request() {
    let payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n";
    let frame = frame_with_prefix(payload);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, http::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.display("http.request.method"), Some("GET"));
    assert_eq!(pkt.display("http.request.uri"), Some("/index.html"));
    assert_eq!(pkt.display("http.request.version"), Some("HTTP/1.1"));
    assert_eq!(pkt.display("http.host"), Some("example.com"));
    assert_eq!(pkt.display("http.user_agent"), Some("curl/8.0"));
    assert_eq!(
        pkt.display("http.authorization"),
        Some("Basic dXNlcjpwYXNz")
    );
    assert_eq!(pkt.info, "GET /index.html HTTP/1.1 ");
}

#[test]
fn http_post_request_content_length() {
    let payload =
        b"POST /api/v1/items HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 42\r\n\r\n{\"x\":1}";
    let frame = frame_with_prefix(payload);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, http::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.display("http.request.method"), Some("POST"));
    assert_eq!(pkt.display("http.request.uri"), Some("/api/v1/items"));
    assert_eq!(
        pkt.field("http.content_length").unwrap().value,
        FieldValue::U64(42)
    );
    assert_eq!(pkt.info, "POST /api/v1/items HTTP/1.1 ");
}

#[test]
fn http_200_response() {
    let payload = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 123\r\n\r\n<html>hi</html>";
    let frame = frame_with_prefix(payload);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, http::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.field("http.response.code").unwrap().value, FieldValue::U64(200));
    assert_eq!(pkt.display("http.response.phrase"), Some("OK"));
    assert_eq!(pkt.display("http.server"), Some("nginx"));
    assert_eq!(pkt.display("http.content_type"), Some("text/html"));
    assert_eq!(
        pkt.field("http.content_length").unwrap().value,
        FieldValue::U64(123)
    );
    assert_eq!(pkt.info, "HTTP/1.1 200 OK  (text/html)");
}

#[test]
fn http_404_with_lf_only() {
    let payload = b"HTTP/1.1 404 Not Found\nContent-Type: text/plain\n\nmissing";
    let frame = frame_with_prefix(payload);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, http::dissect);
    assert_eq!(pkt.field("http.response.code").unwrap().value, FieldValue::U64(404));
    assert_eq!(pkt.display("http.response.phrase"), Some("Not Found"));
    assert_eq!(pkt.display("http.content_type"), Some("text/plain"));
    assert_eq!(pkt.info, "HTTP/1.1 404 Not Found  (text/plain)");
}

#[test]
fn http_non_http_falls_back_to_data() {
    let frame = frame_with_prefix(b"\x00\x01\x02not http at all");
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, http::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert!(pkt.has_protocol("data"));
    assert!(!pkt.has_protocol("http"));
}

#[test]
fn http_truncated_no_panic() {
    for payload in [
        &b"GET"[..],
        &b"GET /"[..],
        &b"GET /x HTTP/1.1"[..],
        &b"HTTP/1.1"[..],
        &b"HTTP/1.1 200"[..],
        &b"HTTP/1.1 200 OK\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nHost:"[..],
    ] {
        let frame = frame_with_prefix(payload);
        let mut state = DissectorState::default();
        let pkt = build_pkt!(frame, PREFIX, state, http::dissect);
        assert_covers(&pkt, PREFIX, frame.len());
    }
}

// ---------------- SSH ----------------

#[test]
fn ssh_banner() {
    let payload = b"SSH-2.0-OpenSSH_8.9\r\n\x00\x00\x01\x0c\x0b\x0e\x00\x00\x00";
    let frame = frame_with_prefix(payload);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, ssh::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.display("ssh.protocol"), Some("SSH-2.0-OpenSSH_8.9"));
    assert_eq!(pkt.display("ssh.version"), Some("2.0"));
    assert_eq!(pkt.display("ssh.software"), Some("OpenSSH_8.9"));
    assert_eq!(pkt.info, "SSH Protocol: SSH-2.0-OpenSSH_8.9");
}

#[test]
fn ssh_banner_lf_only_and_software_with_dashes() {
    let payload = b"SSH-2.0-PuTTY_Release_0.78\n";
    let frame = frame_with_prefix(payload);
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, ssh::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert_eq!(pkt.display("ssh.version"), Some("2.0"));
    assert_eq!(pkt.display("ssh.software"), Some("PuTTY_Release_0.78"));
}

#[test]
fn ssh_non_banner_falls_back_to_data() {
    let frame = frame_with_prefix(b"\x16\x03\x01\x00\x05hello");
    let mut state = DissectorState::default();
    let pkt = build_pkt!(frame, PREFIX, state, ssh::dissect);
    assert_covers(&pkt, PREFIX, frame.len());
    assert!(pkt.has_protocol("data"));
}

// ---------------- fuzz-ish: truncated inputs never panic ----------------

#[test]
fn all_dissectors_tolerate_truncated_and_garbage() {
    let lengths = [0usize, 1, 2, 3, 4, 5, 7, 11, 12, 13, 47, 48, 49, 235, 236, 239, 240, 241];
    for &len in &lengths {
        let payload: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        let frame = frame_with_prefix(&payload);

        macro_rules! check {
            ($name:expr, $call:expr) => {{
                let mut state = DissectorState::default();
                let pkt = build_pkt!(frame, PREFIX, state, $call);
                for l in &pkt.layers {
                    assert_eq!(l.start, PREFIX, "{} len {}", $name, len);
                    assert_eq!(l.end, frame.len(), "{} len {}", $name, len);
                }
            }};
        }
        check!("dns", dns::dissect);
        check!("dhcp", dhcp::dissect);
        check!("ntp", ntp::dissect);
        check!("http", http::dissect);
        check!("ssh", ssh::dissect);
        check!("tls", |ctx, frame, off, b| tls::dissect(
            ctx, frame, off, b, 0, false
        ));
    }
}
