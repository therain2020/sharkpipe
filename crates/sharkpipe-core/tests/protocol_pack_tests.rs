//! M28 protocol pack tests: FTP, SIP, RTP, DHCPv6, Kerberos.
//!
//! Combines direct stream-level assertions (synthetic `ByteStream`s with
//! per-frame attribution), direct datagram dissection, end-to-end
//! `Capture::from_raw` captures over synthetic Ethernet/IPv4/TCP/UDP frames
//! with invariants + determinism checks, and heuristic false-positive vectors.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::dissect::{
    dhcpv6, dns, ftp, kerberos, rtp, sip, Ctx, DissectorState, PacketBuilder,
};
use sharkpipe_core::stream::{ByteStream, StreamEvent};
use sharkpipe_core::types::{FieldValue, FrameMeta, Packet, RawFrame, Severity};
use sharkpipe_core::Capture;

// ---------------------------------------------------------------------------
// Generic helpers
// ---------------------------------------------------------------------------

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];

const SYN: u8 = 0x02;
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
        self.frames.push(raw_frame(n, data));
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

fn pkt(cap: &Capture, n: u32) -> &Packet {
    cap.frame(n)
        .unwrap_or_else(|| panic!("frame {} missing", n))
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

fn bool_field(p: &Packet, name: &str) -> bool {
    match p
        .field(name)
        .unwrap_or_else(|| panic!("frame {} missing field {}", p.meta.number, name))
        .value
    {
        FieldValue::Bool(v) => v,
        ref other => panic!("field {} is not Bool: {:?}", name, other),
    }
}

fn ev_u64(ev: &StreamEvent, name: &str) -> Option<u64> {
    ev.layer
        .fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| match f.value {
            FieldValue::U64(v) => Some(v),
            _ => None,
        })
}

fn ev_str(ev: &StreamEvent, name: &str) -> Option<String> {
    ev.layer
        .fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| f.value.as_str().map(|s| s.to_string()))
}

fn has_note(ev: &StreamEvent) -> bool {
    ev.layer
        .expert
        .iter()
        .any(|x| x.severity == Severity::Note)
}

fn assert_deterministic(cap1: &Capture, cap2: &Capture) {
    assert_eq!(
        serde_json::to_string(&cap1.frames).unwrap(),
        serde_json::to_string(&cap2.frames).unwrap(),
        "capture output must be deterministic"
    );
}

// ---------------------------------------------------------------------------
// FTP
// ---------------------------------------------------------------------------

#[test]
fn ftp_direct_stream_commands_and_multiline_replies() {
    let mut c2s = ByteStream::new();
    c2s.push(1, b"USER anonymous\r\n");
    c2s.push(2, b"PASS test@example.com\r\n");
    c2s.push(3, b"list\r\n"); // lowercase: command kept as sent
    c2s.push(4, b"PWD\r\n");

    let mut s2c = ByteStream::new();
    s2c.push(5, b"331 Password required for anonymous\r\n");
    s2c.push(6, b"230-User logged in\r\n230-Welcome\r\n230 OK\r\n");
    s2c.push(7, b"150 Opening data connection\r\n");

    let mut evs = Vec::new();
    ftp::dissect_stream(&c2s, &s2c, &mut evs);
    assert_eq!(evs.len(), 7);

    let cmds: Vec<&StreamEvent> = evs
        .iter()
        .filter(|e| ev_str(e, "ftp.request.command").is_some())
        .collect();
    assert_eq!(cmds.len(), 4);
    assert_eq!(cmds[0].frame, 1);
    assert_eq!(cmds[0].layer.protocol, "ftp");
    assert_eq!(cmds[0].layer.name, "File Transfer Protocol");
    assert_eq!(
        ev_str(cmds[0], "ftp.request.command").as_deref(),
        Some("USER")
    );
    assert_eq!(
        ev_str(cmds[0], "ftp.request.arg").as_deref(),
        Some("anonymous")
    );
    assert_eq!(cmds[0].info.as_deref(), Some("USER anonymous"));
    assert_eq!(ev_str(cmds[2], "ftp.request.command").as_deref(), Some("list"));
    assert_eq!(ev_str(cmds[3], "ftp.request.command").as_deref(), Some("PWD"));
    assert_eq!(ev_str(cmds[3], "ftp.request.arg").as_deref(), Some(""));
    assert_eq!(cmds[3].frame, 4);

    let reps: Vec<&StreamEvent> = evs
        .iter()
        .filter(|e| ev_u64(e, "ftp.response.code").is_some())
        .collect();
    assert_eq!(reps.len(), 3);
    assert_eq!(ev_u64(reps[0], "ftp.response.code"), Some(331));
    assert_eq!(
        ev_str(reps[0], "ftp.response.arg").as_deref(),
        Some("Password required for anonymous")
    );
    assert_eq!(reps[0].frame, 5);
    // Multi-line reply: line texts joined with spaces, emitted on the frame
    // completing the final line.
    assert_eq!(ev_u64(reps[1], "ftp.response.code"), Some(230));
    assert_eq!(
        ev_str(reps[1], "ftp.response.arg").as_deref(),
        Some("User logged in Welcome OK")
    );
    assert_eq!(reps[1].frame, 6);
    assert_eq!(
        reps[1].info.as_deref(),
        Some("230 User logged in Welcome OK")
    );
    assert_eq!(reps[2].frame, 7);
}

#[test]
fn ftp_unparseable_lines_skipped_without_panic() {
    let mut c2s = ByteStream::new();
    c2s.push(1, b"\x00\x01\x02\r\n123 NOTACOMMAND\r\n\r\nUSER bob\r\n");
    let mut s2c = ByteStream::new();
    s2c.push(2, b"garbage line\r\n230 OK\r\n220-Unterminated\r\n");
    let mut evs = Vec::new();
    ftp::dissect_stream(&c2s, &s2c, &mut evs);

    let cmds: Vec<&StreamEvent> = evs
        .iter()
        .filter(|e| ev_str(e, "ftp.request.command").is_some())
        .collect();
    assert_eq!(cmds.len(), 1);
    assert_eq!(
        ev_str(cmds[0], "ftp.request.command").as_deref(),
        Some("USER")
    );
    assert_eq!(ev_str(cmds[0], "ftp.request.arg").as_deref(), Some("bob"));

    let reps: Vec<&StreamEvent> = evs
        .iter()
        .filter(|e| ev_u64(e, "ftp.response.code").is_some())
        .collect();
    assert_eq!(reps.len(), 1);
    assert_eq!(ev_u64(reps[0], "ftp.response.code"), Some(230));
    assert_eq!(reps[0].frame, 2);

    // Arbitrary junk (including non-UTF8) must never panic.
    for len in 0..64usize {
        let junk: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        let mut s = ByteStream::new();
        s.push(1, &junk);
        let mut e = Vec::new();
        ftp::dissect_stream(&s, &s, &mut e);
    }
}

fn ftp_conn() -> Conn {
    let mut c = Conn::new(40012, 21);
    // Multi-line banner ("220-") so stream.rs's SMTP sniffer ("220 ") does not
    // claim the flow.
    c.s2c(b"220-Welcome to test FTP server\r\n220 Service ready\r\n"); // frame 3
    c.c2s(b"USER anonymous\r\n"); // frame 4
    c.s2c(b"331 Password required\r\n"); // frame 5
    c.c2s(b"PASS secret\r\n"); // frame 6
    c.s2c(b"230 Logged in\r\n"); // frame 7
    let retr = b"RETR report.txt\r\n";
    let split = 6;
    c.c2s(&retr[..split]); // frame 8 incomplete
    c.c2s(&retr[split..]); // frame 9 completes
    c.s2c(b"150 Opening data connection\r\n"); // frame 10
    c.s2c(b"226 Transfer complete\r\n"); // frame 11
    c
}

#[test]
fn ftp_end_to_end_capture() {
    let cap = ftp_conn().capture();
    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("ftp"));
    assert_eq!(f3.top_protocol, "ftp");
    assert_eq!(u64_field(f3, "ftp.response.code"), 220);
    assert_eq!(
        str_field(f3, "ftp.response.arg"),
        "Welcome to test FTP server Service ready"
    );
    assert_eq!(f3.info, "220 Welcome to test FTP server Service ready");
    assert!(str_field(f3, "frame.protocols").contains("ftp"));

    let f4 = pkt(&cap, 4);
    assert_eq!(str_field(f4, "ftp.request.command"), "USER");
    assert_eq!(str_field(f4, "ftp.request.arg"), "anonymous");
    assert_eq!(f4.info, "USER anonymous");

    assert!(!pkt(&cap, 8).has_protocol("ftp"));
    let f9 = pkt(&cap, 9);
    assert_eq!(str_field(f9, "ftp.request.command"), "RETR");
    assert_eq!(str_field(f9, "ftp.request.arg"), "report.txt");
    assert_eq!(pkt(&cap, 11).info, "226 Transfer complete");

    let cap2 = ftp_conn().capture();
    assert_deterministic(&cap, &cap2);
}

// ---------------------------------------------------------------------------
// SIP
// ---------------------------------------------------------------------------

fn sip_invite() -> Vec<u8> {
    b"INVITE sip:bob@example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n\
From: <sip:alice@example.com>;tag=abc\r\n\
To: <sip:bob@example.com>\r\n\
Call-ID: 1234@example.com\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\
\r\n"
    .to_vec()
}

fn sip_ok() -> Vec<u8> {
    b"SIP/2.0 200 OK\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n\
From: <sip:alice@example.com>;tag=abc\r\n\
To: <sip:bob@example.com>;tag=xyz\r\n\
Call-ID: 1234@example.com\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\
\r\n"
    .to_vec()
}

#[test]
fn sip_udp_request_and_response_fields() {
    let req = sip_invite();
    let pkt = run_dissect(&req, 0, sip::dissect);
    assert_single_layer_covers(&pkt, 0, req.len());
    assert!(pkt.has_protocol("sip"));
    assert_eq!(
        pkt.field("sip.method").unwrap().value,
        FieldValue::Str("INVITE".into())
    );
    assert_eq!(str_field(&pkt, "sip.request_uri"), "sip:bob@example.com");
    assert_eq!(str_field(&pkt, "sip.from"), "<sip:alice@example.com>;tag=abc");
    assert_eq!(str_field(&pkt, "sip.to"), "<sip:bob@example.com>");
    assert_eq!(str_field(&pkt, "sip.call_id"), "1234@example.com");
    assert_eq!(str_field(&pkt, "sip.cseq"), "1 INVITE");
    assert!(pkt.field("sip.response_code").is_none());
    assert_eq!(pkt.info, "Request: INVITE sip:bob@example.com");
    assert_eq!(
        pkt.layer("sip").unwrap().name,
        "Session Initiation Protocol"
    );

    let resp = sip_ok();
    let pkt = run_dissect(&resp, 0, sip::dissect);
    assert_single_layer_covers(&pkt, 0, resp.len());
    assert_eq!(u64_field(&pkt, "sip.response_code"), 200);
    assert!(pkt.field("sip.method").is_none());
    assert_eq!(str_field(&pkt, "sip.from"), "<sip:alice@example.com>;tag=abc");
    assert_eq!(str_field(&pkt, "sip.to"), "<sip:bob@example.com>;tag=xyz");
    assert_eq!(str_field(&pkt, "sip.call_id"), "1234@example.com");
    assert_eq!(str_field(&pkt, "sip.cseq"), "1 INVITE");
    assert_eq!(pkt.info, "Status: 200 OK");
}

#[test]
fn sip_udp_over_port_5060_capture() {
    let f1 = eth_ipv4_udp(5060, 5060, &sip_invite());
    let f2 = eth_ipv4_udp(5060, 5060, &sip_ok());
    let f3 = eth_ipv4_udp(5060, 5060, b"not a sip message at all");
    let cap = run_capture(vec![f1, f2, f3]);
    assert_eq!(
        str_field(&cap.frames[0], "frame.protocols"),
        "eth:ip:udp:sip"
    );
    assert_eq!(str_field(&cap.frames[0], "sip.method"), "INVITE");
    assert_eq!(
        str_field(&cap.frames[1], "frame.protocols"),
        "eth:ip:udp:sip"
    );
    assert_eq!(u64_field(&cap.frames[1], "sip.response_code"), 200);
    // Malformed SIP payload on port 5060 falls back to data.
    assert!(cap.frames[2].has_protocol("data"));
    assert_eq!(
        str_field(&cap.frames[2], "frame.protocols"),
        "eth:ip:udp:data"
    );
}

#[test]
fn sip_malformed_inputs_never_panic() {
    let payloads: Vec<Vec<u8>> = vec![
        vec![],
        b"SIP/2.0".to_vec(),
        b"SIP/2.0 20 OK\r\n\r\n".to_vec(),
        b"SIP/2.0 200 OK\r\n".to_vec(),
        b"INVITE\r\n\r\n".to_vec(),
        b"INVITE sip:x SIP/2.0\r\nFrom: a\r\n".to_vec(),
        b"\x00\x01\x02\x03\r\n\r\n".to_vec(),
        vec![0xff; 40],
        b"  \r\n\r\n".to_vec(),
        b"INVITE sip:a SIP/2.0\r\nContent-Length: abc\r\n\r\n".to_vec(),
    ];
    for p in payloads {
        let pkt = run_dissect(&p, 0, sip::dissect);
        assert_single_layer_covers(&pkt, 0, p.len());
    }
    // Truncated prefixes of real messages must not panic either.
    for msg in [sip_invite(), sip_ok()] {
        for cut in 0..msg.len() {
            let pkt = run_dissect(&msg[..cut], 0, sip::dissect);
            assert_single_layer_covers(&pkt, 0, cut);
        }
    }
}

#[test]
fn sip_tcp_stream_content_length_framing() {
    let body = b"v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\n";
    let mut invite_with_body = Vec::new();
    invite_with_body.extend_from_slice(
        b"INVITE sip:bob@example.com SIP/2.0\r\n\
From: <sip:alice@example.com>;tag=abc\r\n\
To: <sip:bob@example.com>\r\n\
Call-ID: call-1@example.com\r\n\
CSeq: 1 INVITE\r\n",
    );
    invite_with_body.extend_from_slice(
        format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes(),
    );
    invite_with_body.extend_from_slice(body);
    let rep = sip_ok();

    // First message split across frames 1/2, second message split 2/3.
    let first_chunk = 30usize;
    let mut s = ByteStream::new();
    s.push(1, &invite_with_body[..first_chunk]);
    let mut second_chunk = invite_with_body[first_chunk..].to_vec();
    second_chunk.extend_from_slice(&rep[..10]);
    s.push(2, &second_chunk);
    s.push(3, &rep[10..]);

    let mut evs = Vec::new();
    sip::dissect_stream(&s, &ByteStream::new(), &mut evs);
    assert_eq!(evs.len(), 2);
    assert_eq!(evs[0].frame, 2);
    assert_eq!(evs[0].layer.protocol, "sip");
    assert_eq!(evs[0].layer.name, "Session Initiation Protocol");
    assert_eq!(ev_str(&evs[0], "sip.method").as_deref(), Some("INVITE"));
    assert_eq!(
        ev_str(&evs[0], "sip.request_uri").as_deref(),
        Some("sip:bob@example.com")
    );
    assert_eq!(
        ev_str(&evs[0], "sip.call_id").as_deref(),
        Some("call-1@example.com")
    );
    assert_eq!(
        evs[0].info.as_deref(),
        Some("Request: INVITE sip:bob@example.com")
    );
    // Content-Length skips the SDP body so the response is parsed cleanly.
    assert_eq!(evs[1].frame, 3);
    assert_eq!(ev_u64(&evs[1], "sip.response_code"), Some(200));
    assert_eq!(ev_str(&evs[1], "sip.cseq").as_deref(), Some("1 INVITE"));
    assert_eq!(evs[1].info.as_deref(), Some("Status: 200 OK"));

    // Incomplete body: nothing is emitted.
    let mut s2 = ByteStream::new();
    s2.push(
        1,
        b"INVITE sip:bob@example.com SIP/2.0\r\nContent-Length: 100\r\n\r\nshort",
    );
    let mut evs2 = Vec::new();
    sip::dissect_stream(&s2, &ByteStream::new(), &mut evs2);
    assert!(evs2.is_empty());

    // Missing header terminator: one best-effort chunk with a Note.
    let mut s3 = ByteStream::new();
    s3.push(1, b"INVITE sip:bob@example.com SIP/2.0\r\nFrom: <sip:a@b>\r\n");
    let mut evs3 = Vec::new();
    sip::dissect_stream(&s3, &ByteStream::new(), &mut evs3);
    assert_eq!(evs3.len(), 1);
    assert!(has_note(&evs3[0]));
    assert_eq!(ev_str(&evs3[0], "sip.method").as_deref(), Some("INVITE"));
    assert_eq!(
        ev_str(&evs3[0], "sip.from").as_deref(),
        Some("<sip:a@b>")
    );

    // Garbage direction stops silently; odd junk never panics.
    let mut s4 = ByteStream::new();
    s4.push(1, b"\x00garbage\r\nmore\r\n");
    let mut evs4 = Vec::new();
    sip::dissect_stream(&ByteStream::new(), &s4, &mut evs4);
    assert!(evs4.is_empty());
    for len in 0..80usize {
        let junk: Vec<u8> = (0..len).map(|i| (i * 23 + 1) as u8).collect();
        let mut s = ByteStream::new();
        s.push(1, &junk);
        let mut e = Vec::new();
        sip::dissect_stream(&s, &s, &mut e);
    }
}

fn sip_conn() -> Conn {
    let mut c = Conn::new(40010, 5060);
    c.c2s(&sip_invite()); // frame 3
    c.s2c(
        b"SIP/2.0 100 Trying\r\n\
Call-ID: 1234@example.com\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\
\r\n",
    ); // frame 4
    let ok = sip_ok();
    let split = 20;
    c.s2c(&ok[..split]); // frame 5 incomplete
    c.s2c(&ok[split..]); // frame 6 completes
    c
}

#[test]
fn sip_tcp_end_to_end_capture() {
    let cap = sip_conn().capture();
    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("sip"));
    assert_eq!(str_field(f3, "sip.method"), "INVITE");
    assert_eq!(str_field(f3, "sip.call_id"), "1234@example.com");
    assert_eq!(f3.info, "Request: INVITE sip:bob@example.com");
    assert!(str_field(f3, "frame.protocols").contains("sip"));

    assert_eq!(u64_field(pkt(&cap, 4), "sip.response_code"), 100);
    assert_eq!(str_field(pkt(&cap, 4), "sip.cseq"), "1 INVITE");
    assert!(!pkt(&cap, 5).has_protocol("sip"));
    let f6 = pkt(&cap, 6);
    assert_eq!(u64_field(f6, "sip.response_code"), 200);
    assert_eq!(str_field(f6, "sip.cseq"), "1 INVITE");
    assert_eq!(str_field(f6, "sip.call_id"), "1234@example.com");
    assert_eq!(f6.info, "Status: 200 OK");

    let cap2 = sip_conn().capture();
    assert_deterministic(&cap, &cap2);
}

// ---------------------------------------------------------------------------
// RTP
// ---------------------------------------------------------------------------

fn rtp_payload(
    version: u8,
    marker: bool,
    ptype: u8,
    seq: u16,
    ts: u32,
    ssrc: u32,
    data: &[u8],
) -> Vec<u8> {
    let mut v = Vec::new();
    v.push((version << 6) & 0xc0);
    v.push(((if marker { 1 } else { 0 }) << 7) | (ptype & 0x7f));
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(&ts.to_be_bytes());
    v.extend_from_slice(&ssrc.to_be_bytes());
    v.extend_from_slice(data);
    v
}

fn dns_query_bytes() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0x8123u16.to_be_bytes()); // ID with top bits 10
    v.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: RD
    v.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    v.extend_from_slice(&0u16.to_be_bytes()); // ancount
    v.extend_from_slice(&0u16.to_be_bytes()); // nscount
    v.extend_from_slice(&0u16.to_be_bytes()); // arcount
    v.extend_from_slice(b"\x07example\x03com\x00");
    v.extend_from_slice(&1u16.to_be_bytes()); // A
    v.extend_from_slice(&1u16.to_be_bytes()); // IN
    v
}

#[test]
fn rtp_looks_like_accepts_rtp_sessions() {
    let p = rtp_payload(2, false, 96, 1, 0x00027100, 0x11223344, &[0xFF; 4]);
    assert!(rtp::looks_like(5000, 5002, &p)); // both ports even, >= 1024
    assert!(rtp::looks_like(5002, 5000, &p));
    assert!(rtp::looks_like(5000, 5001, &p)); // one even port + dynamic PT 96
    assert!(rtp::looks_like(5001, 5000, &p));
    assert!(rtp::looks_like(16384, 16388, &p));
    // Bare 12-byte header is accepted too.
    let hdr = rtp_payload(2, false, 96, 42, 0x00027100, 0x11223344, &[]);
    assert!(rtp::looks_like(5000, 5002, &hdr));
    // Marker bit + static payload type with both even ports.
    let pcmu = rtp_payload(2, true, 0, 7, 0x00027100, 0xdeadbeef, &[0xFF; 2]);
    assert!(rtp::looks_like(40000, 40002, &pcmu));
}

#[test]
fn rtp_looks_like_rejects_non_rtp_and_other_protocols() {
    let base = rtp_payload(2, false, 96, 1, 0x00027100, 0x11223344, &[0xFF; 4]);
    // Empty / short payloads.
    assert!(!rtp::looks_like(5000, 5002, &[]));
    for len in 1..12usize {
        assert!(!rtp::looks_like(5000, 5002, &base[..len]), "len {}", len);
    }
    // Version != 2.
    for ver in [0u8, 1, 3] {
        let p = rtp_payload(ver, false, 96, 1, 0x00027100, 0x11223344, &[0xFF; 4]);
        assert!(!rtp::looks_like(5000, 5002, &p), "version {}", ver);
    }
    // Ports: both odd, below 1024, or one odd with a static payload type.
    assert!(!rtp::looks_like(5001, 5003, &base));
    assert!(!rtp::looks_like(500, 502, &base));
    let static_pt = rtp_payload(2, false, 8, 1, 0x00027100, 0x11223344, &[0xFF; 4]);
    assert!(!rtp::looks_like(5000, 5001, &static_pt));
    assert!(!rtp::looks_like(500, 5002, &static_pt));
    assert!(rtp::looks_like(5000, 5002, &static_pt));

    // DNS message (ID top bits 10 so the RTP version check alone would pass).
    let dns_query = dns_query_bytes();
    assert!(!dns::parse_message(&dns_query).malformed);
    assert_eq!(dns_query[0] >> 6, 2);
    assert!(!rtp::looks_like(5000, 5002, &dns_query));

    // QUIC long header (v1).
    let quic_long = [0xC0u8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(!rtp::looks_like(5000, 5002, &quic_long));

    // DTLS record header (and a full DTLS-looking record).
    let dtls_record = [22u8, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(!rtp::looks_like(5000, 5002, &dtls_record));

    // WireGuard handshake initiation.
    let mut wg = vec![0u8; 148];
    wg[0] = 1;
    assert!(!rtp::looks_like(5000, 5002, &wg));

    // HTTP request / response, TLS ClientHello and application data, SIP text.
    assert!(!rtp::looks_like(
        5000,
        5002,
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ));
    assert!(!rtp::looks_like(
        5000,
        5002,
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    ));
    let tls_client_hello = [0x16u8, 0x03, 0x01, 0x00, 0x2f, 0x01, 0, 0, 0, 0, 0, 0];
    assert!(!rtp::looks_like(5000, 5002, &tls_client_hello));
    let tls_app_data = [0x17u8, 0x03, 0x03, 0x00, 0x10, 0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0];
    assert!(!rtp::looks_like(5000, 5002, &tls_app_data));
    assert!(!rtp::looks_like(
        5000,
        5002,
        b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n"
    ));
}

#[test]
fn rtp_dissect_fields_and_capture() {
    let payload = rtp_payload(2, true, 96, 0x1234, 0x00027100, 0xdeadbeef, &[0xFF; 4]);
    let pkt = run_dissect(&payload, 0, rtp::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert!(pkt.has_protocol("rtp"));
    assert_eq!(u64_field(&pkt, "rtp.version"), 2);
    assert!(bool_field(&pkt, "rtp.marker"));
    assert_eq!(u64_field(&pkt, "rtp.p_type"), 96);
    assert_eq!(u64_field(&pkt, "rtp.seq"), 0x1234);
    assert_eq!(u64_field(&pkt, "rtp.timestamp"), 0x00027100);
    assert_eq!(u64_field(&pkt, "rtp.ssrc"), 0xdeadbeef);
    assert_eq!(pkt.info, "PT=96 SSRC=0xdeadbeef Seq=4660 Time=160000");

    let p2 = rtp_payload(2, false, 0, 1, 0x00027100, 1, &[0xFF; 2]);
    let pkt2 = run_dissect(&p2, 0, rtp::dissect);
    assert!(!bool_field(&pkt2, "rtp.marker"));
    assert_eq!(u64_field(&pkt2, "rtp.p_type"), 0);

    // Heuristic dispatch over UDP.
    let f1 = eth_ipv4_udp(5000, 5002, &payload);
    let f2 = eth_ipv4_udp(5002, 5000, &p2);
    let cap = run_capture(vec![f1, f2]);
    assert_eq!(
        str_field(&cap.frames[0], "frame.protocols"),
        "eth:ip:udp:rtp"
    );
    assert_eq!(u64_field(&cap.frames[0], "rtp.ssrc"), 0xdeadbeef);
    assert_eq!(
        str_field(&cap.frames[1], "frame.protocols"),
        "eth:ip:udp:rtp"
    );
    assert_eq!(u64_field(&cap.frames[1], "rtp.seq"), 1);
}

#[test]
fn rtp_truncated_or_invalid_falls_back_to_data() {
    let full = rtp_payload(2, false, 96, 1, 0x00027100, 1, &[]);
    let short = &full[..8];
    let pkt = run_dissect(short, 0, rtp::dissect);
    assert_single_layer_covers(&pkt, 0, 8);
    assert!(pkt.has_protocol("data"));
    assert!(!pkt.has_protocol("rtp"));

    let bad_ver = rtp_payload(1, false, 96, 1, 0x00027100, 1, &[0xFF; 4]);
    let pkt = run_dissect(&bad_ver, 0, rtp::dissect);
    assert_single_layer_covers(&pkt, 0, bad_ver.len());
    assert!(pkt.has_protocol("data"));

    for len in 0..40usize {
        let junk: Vec<u8> = (0..len).map(|i| (i * 13 + 5) as u8).collect();
        let pkt = run_dissect(&junk, 0, rtp::dissect);
        assert_single_layer_covers(&pkt, 0, len);
    }
}

// ---------------------------------------------------------------------------
// DHCPv6
// ---------------------------------------------------------------------------

fn dhcpv6_opt(code: u16, value: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&code.to_be_bytes());
    v.extend_from_slice(&(value.len() as u16).to_be_bytes());
    v.extend_from_slice(value);
    v
}

fn dhcpv6_solicit() -> Vec<u8> {
    let mut v = vec![1, 0x01, 0x02, 0x03]; // Solicit, transaction id 010203
    v.extend_from_slice(&dhcpv6_opt(1, &[0x00, 0x03, 0x00, 0x01, 0xaa, 0xbb])); // client id
    v.extend_from_slice(&dhcpv6_opt(6, &[0x00, 0x17, 0x00, 0x18])); // ORO
    v
}

fn dhcpv6_reply() -> Vec<u8> {
    let mut v = vec![7, 0x01, 0x02, 0x03]; // Reply
    v.extend_from_slice(&dhcpv6_opt(1, &[0x00, 0x03, 0x00, 0x01, 0xaa, 0xbb])); // client id
    v.extend_from_slice(&dhcpv6_opt(
        2,
        &[0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x11, 0x22],
    )); // server id
    v.extend_from_slice(&dhcpv6_opt(3, &[0u8; 12])); // IA_NA (opaque here)
    v
}

#[test]
fn dhcpv6_solicit_and_reply_fields() {
    let sol = dhcpv6_solicit();
    let pkt = run_dissect(&sol, 0, dhcpv6::dissect);
    assert_single_layer_covers(&pkt, 0, sol.len());
    assert!(pkt.has_protocol("dhcpv6"));
    assert_eq!(pkt.layer("dhcpv6").unwrap().name, "DHCPv6");
    assert_eq!(u64_field(&pkt, "dhcpv6.msgtype"), 1);
    assert_eq!(pkt.display("dhcpv6.msgtype"), Some("Solicit"));
    assert_eq!(str_field(&pkt, "dhcpv6.transaction_id"), "010203");
    let codes: Vec<u64> = pkt
        .fields("dhcpv6.option.code")
        .map(|f| match f.value {
            FieldValue::U64(v) => v,
            _ => panic!("option code not U64"),
        })
        .collect();
    assert_eq!(codes, vec![1, 6]);
    assert_eq!(str_field(&pkt, "dhcpv6.client_id"), "00030001aabb");
    assert!(pkt.field("dhcpv6.server_id").is_none());
    assert_eq!(pkt.info, "DHCPv6 Solicit - Transaction ID 0x010203");

    let rep = dhcpv6_reply();
    let pkt = run_dissect(&rep, 0, dhcpv6::dissect);
    assert_single_layer_covers(&pkt, 0, rep.len());
    assert_eq!(u64_field(&pkt, "dhcpv6.msgtype"), 7);
    assert_eq!(pkt.display("dhcpv6.msgtype"), Some("Reply"));
    let codes: Vec<u64> = pkt
        .fields("dhcpv6.option.code")
        .map(|f| match f.value {
            FieldValue::U64(v) => v,
            _ => panic!("option code not U64"),
        })
        .collect();
    assert_eq!(codes, vec![1, 2, 3]);
    assert_eq!(str_field(&pkt, "dhcpv6.client_id"), "00030001aabb");
    assert_eq!(str_field(&pkt, "dhcpv6.server_id"), "0002000000011122");
    assert_eq!(pkt.info, "DHCPv6 Reply - Transaction ID 0x010203");
}

#[test]
fn dhcpv6_truncated_options_and_short_payload() {
    // Header + valid client id + option whose declared length exceeds payload.
    let mut payload = vec![1, 0xaa, 0xbb, 0xcc];
    payload.extend_from_slice(&dhcpv6_opt(1, &[0x01, 0x02]));
    payload.extend_from_slice(&[0x00, 0x06, 0x00, 0x10, 0x01]); // code 6, len 16, 1 byte
    let pkt = run_dissect(&payload, 0, dhcpv6::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert_eq!(str_field(&pkt, "dhcpv6.client_id"), "0102");
    assert!(pkt
        .expert
        .iter()
        .any(|e| e.severity == Severity::Note && e.message.contains("DHCPv6")));

    // Trailing partial option header -> Note, stops.
    let payload2 = vec![3, 1, 2, 3, 0x00, 0x01];
    let pkt = run_dissect(&payload2, 0, dhcpv6::dissect);
    assert_single_layer_covers(&pkt, 0, payload2.len());
    assert!(pkt.expert.iter().any(|e| e.severity == Severity::Note));

    // Too short for the header -> data fallback.
    for len in 0..4usize {
        let p = vec![1u8; len];
        let pkt = run_dissect(&p, 0, dhcpv6::dissect);
        assert_single_layer_covers(&pkt, 0, len);
        if len > 0 {
            assert!(pkt.has_protocol("data"));
        }
    }
    // Garbage of all lengths never panics.
    for len in 4..64usize {
        let junk: Vec<u8> = (0..len).map(|i| (i * 29 + 3) as u8).collect();
        let pkt = run_dissect(&junk, 0, dhcpv6::dissect);
        assert_single_layer_covers(&pkt, 0, len);
    }
}

#[test]
fn dhcpv6_over_udp_ports_546_547() {
    let f1 = eth_ipv4_udp(546, 547, &dhcpv6_solicit());
    let f2 = eth_ipv4_udp(547, 546, &dhcpv6_reply());
    let cap = run_capture(vec![f1, f2]);
    assert_eq!(
        str_field(&cap.frames[0], "frame.protocols"),
        "eth:ip:udp:dhcpv6"
    );
    assert_eq!(u64_field(&cap.frames[0], "dhcpv6.msgtype"), 1);
    assert_eq!(str_field(&cap.frames[0], "dhcpv6.client_id"), "00030001aabb");
    assert_eq!(
        str_field(&cap.frames[1], "frame.protocols"),
        "eth:ip:udp:dhcpv6"
    );
    assert_eq!(u64_field(&cap.frames[1], "dhcpv6.msgtype"), 7);
    assert_eq!(
        str_field(&cap.frames[1], "dhcpv6.server_id"),
        "0002000000011122"
    );
}

// ---------------------------------------------------------------------------
// Kerberos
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

fn kerb_general_string(s: &str) -> Vec<u8> {
    tlv(0x1B, s.as_bytes())
}

fn kerb_principal_contents(name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&tlv(0xA0, &ber_int(1))); // name-type = NT-PRINCIPAL
    v.extend_from_slice(&tlv(0xA1, &kerb_general_string(name))); // name-string [1]
    v
}

/// AS-REQ (app 10) or TGS-REQ (app 12): KDC-REQ wrapper.
fn kerberos_as_req(msg_type: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&tlv(0xA0, &tlv(0x03, &[0x40, 0x00, 0x00, 0x00]))); // kdc-options
    body.extend_from_slice(&tlv(0xA1, &kerb_principal_contents("alice"))); // cname
    body.extend_from_slice(&tlv(0xA2, &kerb_general_string("EXAMPLE.COM"))); // realm
    body.extend_from_slice(&tlv(0xA3, &kerb_principal_contents("krbtgt"))); // sname
    let mut top = Vec::new();
    top.extend_from_slice(&tlv(0xA1, &ber_int(5))); // pvno [1]
    top.extend_from_slice(&tlv(0xA2, &ber_int(msg_type as i64))); // msg-type [2]
    top.extend_from_slice(&tlv(0xA4, &body)); // req-body [4]
    tlv(0x60 | (msg_type as u8), &top)
}

fn kerberos_as_rep() -> Vec<u8> {
    let mut top = Vec::new();
    top.extend_from_slice(&tlv(0xA0, &ber_int(5))); // pvno [0]
    top.extend_from_slice(&tlv(0xA1, &ber_int(11))); // msg-type [1]
    top.extend_from_slice(&tlv(0xA3, &kerb_general_string("EXAMPLE.COM"))); // crealm [3]
    top.extend_from_slice(&tlv(0xA4, &kerb_principal_contents("bob"))); // cname [4]
    tlv(0x60 | 11, &top)
}

fn kerberos_error() -> Vec<u8> {
    let mut top = Vec::new();
    top.extend_from_slice(&tlv(0xA0, &ber_int(5))); // pvno
    top.extend_from_slice(&tlv(0xA1, &ber_int(30))); // msg-type
    top.extend_from_slice(&tlv(0xA6, &ber_int(25))); // error-code [6]
    top.extend_from_slice(&tlv(0xA9, &kerb_general_string("EXAMPLE.COM"))); // realm [9]
    top.extend_from_slice(&tlv(0xAA, &kerb_principal_contents("krbtgt"))); // sname [10]
    tlv(0x60 | 30, &top)
}

fn ktcp(msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    v.extend_from_slice(msg);
    v
}

#[test]
fn kerberos_as_req_ber_fields() {
    let payload = kerberos_as_req(10);
    let pkt = run_dissect(&payload, 0, kerberos::dissect);
    assert_single_layer_covers(&pkt, 0, payload.len());
    assert!(pkt.has_protocol("kerberos"));
    assert_eq!(pkt.layer("kerberos").unwrap().name, "Kerberos");
    assert_eq!(u64_field(&pkt, "kerberos.msg_type"), 10);
    assert_eq!(pkt.display("kerberos.msg_type"), Some("AS-REQ"));
    assert_eq!(str_field(&pkt, "kerberos.realm"), "EXAMPLE.COM");
    assert_eq!(str_field(&pkt, "kerberos.cname"), "alice");
    assert_eq!(str_field(&pkt, "kerberos.sname"), "krbtgt");
    assert!(pkt.field("kerberos.error_code").is_none());
    assert_eq!(pkt.info, "AS-REQ (EXAMPLE.COM)");

    // TGS-REQ shares the KDC-REQ layout with application tag 12.
    let tgs = kerberos_as_req(12);
    let pkt = run_dissect(&tgs, 0, kerberos::dissect);
    assert_eq!(u64_field(&pkt, "kerberos.msg_type"), 12);
    assert_eq!(pkt.display("kerberos.msg_type"), Some("TGS-REQ"));
    assert_eq!(str_field(&pkt, "kerberos.realm"), "EXAMPLE.COM");
    assert_eq!(str_field(&pkt, "kerberos.cname"), "alice");
    assert_eq!(pkt.info, "TGS-REQ (EXAMPLE.COM)");
}

#[test]
fn kerberos_as_rep_and_error_fields() {
    let rep = kerberos_as_rep();
    let pkt = run_dissect(&rep, 0, kerberos::dissect);
    assert_single_layer_covers(&pkt, 0, rep.len());
    assert_eq!(u64_field(&pkt, "kerberos.msg_type"), 11);
    assert_eq!(pkt.display("kerberos.msg_type"), Some("AS-REP"));
    assert_eq!(str_field(&pkt, "kerberos.realm"), "EXAMPLE.COM");
    assert_eq!(str_field(&pkt, "kerberos.cname"), "bob");
    assert!(pkt.field("kerberos.sname").is_none());
    assert_eq!(pkt.info, "AS-REP (EXAMPLE.COM)");

    let err = kerberos_error();
    let pkt = run_dissect(&err, 0, kerberos::dissect);
    assert_single_layer_covers(&pkt, 0, err.len());
    assert_eq!(u64_field(&pkt, "kerberos.msg_type"), 30);
    assert_eq!(pkt.display("kerberos.msg_type"), Some("KRB-ERROR"));
    assert_eq!(u64_field(&pkt, "kerberos.error_code"), 25);
    assert_eq!(str_field(&pkt, "kerberos.realm"), "EXAMPLE.COM");
    assert_eq!(str_field(&pkt, "kerberos.sname"), "krbtgt");
    assert!(pkt.field("kerberos.cname").is_none());
    assert_eq!(pkt.info, "KRB-ERROR (EXAMPLE.COM)");
}

#[test]
fn kerberos_tcp_stream_framing() {
    let req = ktcp(&kerberos_as_req(10));
    let rep = ktcp(&kerberos_as_rep());
    let tgs = ktcp(&kerberos_as_req(12));
    let mut c2s = ByteStream::new();
    let split1 = 10;
    c2s.push(2, &req[..split1]);
    c2s.push(3, &req[split1..]); // AS-REQ completes on frame 3
    c2s.push(4, &tgs); // TGS-REQ on frame 4
    let mut s2c = ByteStream::new();
    s2c.push(5, &rep); // AS-REP on frame 5

    let mut evs = Vec::new();
    kerberos::dissect_stream(&c2s, &s2c, &mut evs);
    assert_eq!(evs.len(), 3);
    assert_eq!(evs[0].frame, 3);
    assert_eq!(evs[0].layer.protocol, "kerberos");
    assert_eq!(evs[0].layer.name, "Kerberos");
    assert_eq!(ev_u64(&evs[0], "kerberos.msg_type"), Some(10));
    assert_eq!(
        ev_str(&evs[0], "kerberos.realm").as_deref(),
        Some("EXAMPLE.COM")
    );
    assert_eq!(ev_str(&evs[0], "kerberos.cname").as_deref(), Some("alice"));
    assert_eq!(ev_str(&evs[0], "kerberos.sname").as_deref(), Some("krbtgt"));
    assert_eq!(evs[0].info.as_deref(), Some("AS-REQ (EXAMPLE.COM)"));
    assert_eq!(evs[1].frame, 4);
    assert_eq!(ev_u64(&evs[1], "kerberos.msg_type"), Some(12));
    assert_eq!(evs[1].info.as_deref(), Some("TGS-REQ (EXAMPLE.COM)"));
    assert_eq!(evs[2].frame, 5);
    assert_eq!(ev_u64(&evs[2], "kerberos.msg_type"), Some(11));
    assert_eq!(ev_str(&evs[2], "kerberos.cname").as_deref(), Some("bob"));
    assert_eq!(evs[2].info.as_deref(), Some("AS-REP (EXAMPLE.COM)"));

    // Malformed BER inside a valid length-prefixed record -> Note, then continues.
    let mut stream = Vec::new();
    stream.extend_from_slice(&ktcp(&[0x6A, 0x82, 0x01])); // truncated BER
    stream.extend_from_slice(&rep);
    let mut s = ByteStream::new();
    s.push(1, &stream);
    let mut evs = Vec::new();
    kerberos::dissect_stream(&s, &ByteStream::new(), &mut evs);
    assert_eq!(evs.len(), 2);
    assert!(has_note(&evs[0]));
    assert_eq!(evs[0].info.as_deref(), Some("Kerberos (malformed)"));
    assert_eq!(ev_u64(&evs[1], "kerberos.msg_type"), Some(11));

    // Zero/oversized/incomplete framing and arbitrary junk never panic.
    for junk in [
        &b""[..],
        &b"\x00"[..],
        &[0u8, 0, 0, 0][..],
        &[0u8, 0, 0, 1, 0xFF][..],
        &[0xFFu8, 0xFF, 0xFF, 0xFF][..],
        &[0u8, 0, 0, 50, 0x6A, 0xA0][..],
    ] {
        let mut s = ByteStream::new();
        s.push(1, junk);
        let mut e = Vec::new();
        kerberos::dissect_stream(&s, &s, &mut e);
    }
    for len in 0..80usize {
        let junk: Vec<u8> = (0..len).map(|i| (i * 19 + 7) as u8).collect();
        let mut s = ByteStream::new();
        s.push(1, &junk);
        let mut e = Vec::new();
        kerberos::dissect_stream(&s, &s, &mut e);
    }
}

#[test]
fn kerberos_udp_malformed_falls_back_to_data() {
    let bad_inputs: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x6A],
        vec![0x6A, 0x82, 0x01],
        vec![0x30, 0x03, 0x02, 0x01, 0x05], // universal SEQUENCE, not APPLICATION
        vec![0x6F, 0x05, 0xA0, 0x03, 0x02, 0x01, 0x05], // unknown application tag 15
        vec![0xFF; 20],
    ];
    for p in &bad_inputs {
        let pkt = run_dissect(p, 0, kerberos::dissect);
        assert_single_layer_covers(&pkt, 0, p.len());
        if !p.is_empty() {
            assert!(pkt.has_protocol("data"));
            assert!(!pkt.has_protocol("kerberos"));
        }
    }
    // Truncated prefixes of a real AS-REQ fall back without panicking.
    let full = kerberos_as_req(10);
    for cut in 0..full.len() {
        let pkt = run_dissect(&full[..cut], 0, kerberos::dissect);
        assert_single_layer_covers(&pkt, 0, cut);
    }
    // Garbage of all lengths never panics.
    for len in 0..64usize {
        let junk: Vec<u8> = (0..len).map(|i| (i * 17 + 9) as u8).collect();
        let pkt = run_dissect(&junk, 0, kerberos::dissect);
        assert_single_layer_covers(&pkt, 0, len);
    }
}

fn kerberos_conn() -> Conn {
    let mut c = Conn::new(40011, 88);
    c.c2s(&ktcp(&kerberos_as_req(10))); // frame 3
    let rep = ktcp(&kerberos_as_rep());
    let split = 7;
    c.s2c(&rep[..split]); // frame 4 incomplete
    c.s2c(&rep[split..]); // frame 5 completes
    c
}

#[test]
fn kerberos_tcp_end_to_end_capture() {
    let cap = kerberos_conn().capture();
    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("kerberos"));
    assert_eq!(f3.top_protocol, "kerberos");
    assert_eq!(u64_field(f3, "kerberos.msg_type"), 10);
    assert_eq!(str_field(f3, "kerberos.realm"), "EXAMPLE.COM");
    assert_eq!(str_field(f3, "kerberos.cname"), "alice");
    assert_eq!(str_field(f3, "kerberos.sname"), "krbtgt");
    assert_eq!(f3.info, "AS-REQ (EXAMPLE.COM)");
    assert!(str_field(f3, "frame.protocols").contains("kerberos"));
    assert!(!pkt(&cap, 4).has_protocol("kerberos"));
    let f5 = pkt(&cap, 5);
    assert_eq!(u64_field(f5, "kerberos.msg_type"), 11);
    assert_eq!(str_field(f5, "kerberos.realm"), "EXAMPLE.COM");
    assert_eq!(f5.info, "AS-REP (EXAMPLE.COM)");

    let cap2 = kerberos_conn().capture();
    assert_deterministic(&cap, &cap2);
}

// ---------------------------------------------------------------------------
// Mixed capture: invariants + determinism
// ---------------------------------------------------------------------------

#[test]
fn protocol_pack_mixed_capture_invariants_and_determinism() {
    let frames = || {
        vec![
            eth_ipv4_udp(546, 547, &dhcpv6_solicit()),
            eth_ipv4_udp(547, 546, &dhcpv6_reply()),
            eth_ipv4_udp(5060, 5060, &sip_invite()),
            eth_ipv4_udp(5060, 5060, &sip_ok()),
            eth_ipv4_udp(
                5000,
                5002,
                &rtp_payload(2, false, 96, 1, 0x00027100, 0x11223344, &[0xFF; 4]),
            ),
            eth_ipv4_udp(88, 88, &kerberos_as_req(10)),
            eth_ipv4_udp(88, 88, &kerberos_error()),
            eth_ipv4_udp(5000, 5002, b"GET / HTTP/1.1\r\n\r\n"),
        ]
    };
    let cap1 = run_capture(frames());
    let cap2 = run_capture(frames());
    assert_eq!(cap1.frames.len(), 8);
    assert_eq!(
        str_field(&cap1.frames[0], "frame.protocols"),
        "eth:ip:udp:dhcpv6"
    );
    assert_eq!(
        str_field(&cap1.frames[2], "frame.protocols"),
        "eth:ip:udp:sip"
    );
    assert_eq!(
        str_field(&cap1.frames[4], "frame.protocols"),
        "eth:ip:udp:rtp"
    );
    assert_eq!(
        str_field(&cap1.frames[5], "frame.protocols"),
        "eth:ip:udp:kerberos"
    );
    assert_eq!(u64_field(&cap1.frames[5], "kerberos.msg_type"), 10);
    assert_eq!(
        str_field(&cap1.frames[6], "frame.protocols"),
        "eth:ip:udp:kerberos"
    );
    assert_eq!(u64_field(&cap1.frames[6], "kerberos.error_code"), 25);
    // HTTP payload on RTP-style ports is rejected by the heuristic.
    assert_eq!(
        str_field(&cap1.frames[7], "frame.protocols"),
        "eth:ip:udp:data"
    );
    for f in &cap1.frames {
        assert_eq!(f.consumed, f.meta.captured_len as usize);
    }
    assert_deterministic(&cap1, &cap2);
    assert_eq!(
        serde_json::to_string(&cap1.summary).unwrap(),
        serde_json::to_string(&cap2.summary).unwrap()
    );
}
