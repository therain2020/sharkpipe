//! Stream-level application dissection tests (M9b): HTTP/1, WebSocket, MQTT,
//! SMTP, DNS-over-TCP, SSH banner, and the new cleartext findings.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::types::{FieldValue, Packet, RawFrame};
use sharkpipe_core::Capture;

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

/// Builds a TCP conversation (client 10.0.0.1 -> server 10.0.0.2) with a
/// handshake so the flow's client direction is unambiguous.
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
        // SYN (seq 1000) and SYN-ACK (seq 5000).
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

    /// Client -> server data segment.
    fn c2s(&mut self, payload: &[u8]) {
        let seq = self.cseq;
        self.cseq += payload.len() as u32;
        let ack = self.sseq;
        self.push(false, seq, ack, PSH | ACK, payload);
    }

    /// Server -> client data segment.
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

// ---------------------------------------------------------------------------
// HTTP/1
// ---------------------------------------------------------------------------

#[test]
fn http_request_split_and_response() {
    let mut c = Conn::new(40001, 80);
    let req = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test/1.0\r\n\r\n";
    c.c2s(&req[..20]);
    c.c2s(&req[20..]);
    let resp = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello";
    c.s2c(resp);
    // POST with a body followed by a pipelined GET in the same segment.
    c.c2s(b"POST /submit HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nabcdGET /next HTTP/1.1\r\nHost: x\r\n\r\n");
    let cap = c.capture();

    // Incomplete request head in frame 3: no http layer yet.
    let f3 = pkt(&cap, 3);
    assert!(!f3.has_protocol("http"));
    assert_eq!(f3.top_protocol, "data");

    // Request completes on frame 4.
    let f4 = pkt(&cap, 4);
    assert!(f4.has_protocol("http"));
    assert_eq!(f4.top_protocol, "http");
    assert_eq!(str_field(f4, "http.request.method"), "GET");
    assert_eq!(str_field(f4, "http.request.uri"), "/index.html");
    assert_eq!(str_field(f4, "http.request.version"), "HTTP/1.1");
    assert_eq!(str_field(f4, "http.host"), "example.com");
    assert_eq!(str_field(f4, "http.user_agent"), "test/1.0");
    assert_eq!(f4.info, "GET /index.html HTTP/1.1");

    // Response on frame 5.
    let f5 = pkt(&cap, 5);
    assert!(f5.has_protocol("http"));
    assert_eq!(u64_field(f5, "http.response.code"), 200);
    assert_eq!(str_field(f5, "http.response.phrase"), "OK");
    assert_eq!(str_field(f5, "http.server"), "nginx");
    assert_eq!(str_field(f5, "http.content_type"), "text/html");
    assert_eq!(u64_field(f5, "http.content_length"), 5);
    assert_eq!(f5.info, "HTTP/1.1 200 OK  (text/html)");

    // Two requests parsed out of frame 6 (POST body skipped, then GET).
    let f6 = pkt(&cap, 6);
    let methods: Vec<String> = f6
        .fields("http.request.method")
        .filter_map(|f| f.value.as_str().map(|s| s.to_string()))
        .collect();
    assert_eq!(methods, vec!["POST".to_string(), "GET".to_string()]);
    let uris: Vec<String> = f6
        .fields("http.request.uri")
        .filter_map(|f| f.value.as_str().map(|s| s.to_string()))
        .collect();
    assert_eq!(uris, vec!["/submit".to_string(), "/next".to_string()]);
    assert!(cap.findings.iter().any(|f| f.category == "http_cleartext"));
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

fn ws_frame(fin: bool, opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut v = Vec::new();
    v.push((if fin { 0x80 } else { 0 }) | opcode);
    let len = payload.len();
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    if len < 126 {
        v.push(mask_bit | len as u8);
    } else {
        v.push(mask_bit | 126);
        v.extend_from_slice(&(len as u16).to_be_bytes());
    }
    if let Some(m) = mask {
        v.extend_from_slice(&m);
        for (i, b) in payload.iter().enumerate() {
            v.push(b ^ m[i % 4]);
        }
    } else {
        v.extend_from_slice(payload);
    }
    v
}

#[test]
fn websocket_upgrade_and_frames() {
    let mut c = Conn::new(40002, 80);
    c.c2s(b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    c.s2c(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    // Client masked text frame.
    c.c2s(&ws_frame(true, 1, b"Hello", Some([1, 2, 3, 4])));
    // Server unmasked fragmented text message: "Hel" + "lo!".
    c.s2c(&ws_frame(false, 1, b"Hel", None));
    c.s2c(&ws_frame(true, 0, b"lo!", None));
    // Server unmasked single text frame.
    c.s2c(&ws_frame(true, 1, b"hi", None));
    // Client masked ping.
    c.c2s(&ws_frame(true, 9, b"p", Some([9, 8, 7, 6])));
    let cap = c.capture();

    // Upgrade handshake.
    let f3 = pkt(&cap, 3);
    assert_eq!(str_field(f3, "http.upgrade"), "websocket");
    let f4 = pkt(&cap, 4);
    assert_eq!(u64_field(f4, "http.response.code"), 101);
    assert_eq!(str_field(f4, "http.upgrade"), "websocket");

    // Client masked text frame (frame 5).
    let f5 = pkt(&cap, 5);
    assert!(f5.has_protocol("websocket"));
    assert_eq!(f5.top_protocol, "websocket");
    assert!(bool_field(f5, "websocket.fin"));
    assert_eq!(u64_field(f5, "websocket.opcode"), 1);
    assert!(bool_field(f5, "websocket.mask"));
    assert_eq!(u64_field(f5, "websocket.payload_len"), 5);
    assert_eq!(str_field(f5, "websocket.payload"), "Hello");
    assert_eq!(f5.info, "WebSocket text, 5 bytes");

    // Fragmented server message: first frame (6) has no payload field.
    let f6 = pkt(&cap, 6);
    assert_eq!(u64_field(f6, "websocket.opcode"), 1);
    assert!(!bool_field(f6, "websocket.fin"));
    assert!(!bool_field(f6, "websocket.mask"));
    assert!(f6.field("websocket.payload").is_none());

    // Final continuation frame (7) carries the reassembled payload.
    let f7 = pkt(&cap, 7);
    assert_eq!(u64_field(f7, "websocket.opcode"), 0);
    assert!(bool_field(f7, "websocket.fin"));
    assert_eq!(u64_field(f7, "websocket.payload_len"), 3);
    assert_eq!(str_field(f7, "websocket.payload"), "Hello!");
    assert_eq!(f7.info, "WebSocket text, 6 bytes");

    // Single server text frame (8).
    let f8 = pkt(&cap, 8);
    assert_eq!(str_field(f8, "websocket.payload"), "hi");
    assert_eq!(f8.info, "WebSocket text, 2 bytes");

    // Ping frame (9).
    let f9 = pkt(&cap, 9);
    assert_eq!(u64_field(f9, "websocket.opcode"), 9);
    assert_eq!(f9.info, "WebSocket ping");
    assert_eq!(
        f9.field("websocket.payload").unwrap().value,
        FieldValue::Bytes(b"p".to_vec())
    );

    // No stray http layers after the upgrade.
    assert!(!pkt(&cap, 5).has_protocol("http"));
    assert!(!pkt(&cap, 6).has_protocol("http"));
}

// ---------------------------------------------------------------------------
// MQTT
// ---------------------------------------------------------------------------

fn mqtt_str(s: &str) -> Vec<u8> {
    let mut v = (s.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(s.as_bytes());
    v
}

fn mqtt_packet(header: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![header];
    let mut len = body.len();
    loop {
        let mut b = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            b |= 0x80;
        }
        v.push(b);
        if len == 0 {
            break;
        }
    }
    v.extend_from_slice(body);
    v
}

#[test]
fn mqtt_session_and_publish() {
    let mut c = Conn::new(40003, 1883);

    // CONNECT (3.1.1, clean session, keep alive 60, client "client-1").
    let mut connect_body = mqtt_str("MQTT");
    connect_body.push(4);
    connect_body.push(0x02);
    connect_body.extend_from_slice(&60u16.to_be_bytes());
    connect_body.extend_from_slice(&mqtt_str("client-1"));
    c.c2s(&mqtt_packet(0x10, &connect_body));

    // CONNACK rc=0.
    c.s2c(&mqtt_packet(0x20, &[0x00, 0x00]));

    // PUBLISH qos 0 topic "sensors/temp" payload "25.3", split across 2 frames.
    let mut pub_body = mqtt_str("sensors/temp");
    pub_body.extend_from_slice(b"25.3");
    let publish = mqtt_packet(0x30, &pub_body);
    c.c2s(&publish[..5]);
    c.c2s(&publish[5..]);

    // SUBSCRIBE msgid=1 topic "sensors/#" qos 0.
    let mut sub_body = 1u16.to_be_bytes().to_vec();
    sub_body.extend_from_slice(&mqtt_str("sensors/#"));
    sub_body.push(0);
    c.c2s(&mqtt_packet(0x82, &sub_body));

    // SUBACK msgid=1 rc=0.
    c.s2c(&mqtt_packet(0x90, &[0x00, 0x01, 0x00]));

    let cap = c.capture();

    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("mqtt"));
    assert_eq!(f3.top_protocol, "mqtt");
    assert_eq!(u64_field(f3, "mqtt.type"), 1);
    assert_eq!(str_field(f3, "mqtt.protocol"), "MQTT");
    assert_eq!(u64_field(f3, "mqtt.protocol_version"), 4);
    assert!(bool_field(f3, "mqtt.flags.clean_session"));
    assert_eq!(u64_field(f3, "mqtt.keep_alive"), 60);
    assert_eq!(str_field(f3, "mqtt.clientid"), "client-1");
    assert_eq!(f3.info, "CONNECT client=client-1 keep_alive=60");

    let f4 = pkt(&cap, 4);
    assert_eq!(u64_field(f4, "mqtt.type"), 2);
    assert_eq!(u64_field(f4, "mqtt.connack.rc"), 0);
    assert_eq!(f4.info, "CONNACK rc=0");

    // Publish completes on frame 6 (second half); frame 5 is incomplete.
    assert!(!pkt(&cap, 5).has_protocol("mqtt"));
    let f6 = pkt(&cap, 6);
    assert_eq!(u64_field(f6, "mqtt.type"), 3);
    assert!(!bool_field(f6, "mqtt.publish.dup"));
    assert_eq!(u64_field(f6, "mqtt.publish.qos"), 0);
    assert!(!bool_field(f6, "mqtt.publish.retain"));
    assert_eq!(str_field(f6, "mqtt.topic"), "sensors/temp");
    assert_eq!(u64_field(f6, "mqtt.payload.len"), 4);
    assert_eq!(str_field(f6, "mqtt.payload"), "25.3");
    assert_eq!(f6.info, "PUBLISH topic=sensors/temp qos=0 len=4");

    let f7 = pkt(&cap, 7);
    assert_eq!(u64_field(f7, "mqtt.type"), 8);
    assert_eq!(u64_field(f7, "mqtt.msgid"), 1);
    assert_eq!(str_field(f7, "mqtt.subscribe.topic"), "sensors/#");
    assert_eq!(u64_field(f7, "mqtt.subscribe.qos"), 0);

    let f8 = pkt(&cap, 8);
    assert_eq!(u64_field(f8, "mqtt.type"), 9);
    assert_eq!(u64_field(f8, "mqtt.msgid"), 1);
    assert_eq!(u64_field(f8, "mqtt.suback.rc"), 0);

    assert!(cap.findings.iter().any(|f| f.category == "mqtt_cleartext"));
}

// ---------------------------------------------------------------------------
// SMTP
// ---------------------------------------------------------------------------

#[test]
fn smtp_conversation_and_data() {
    let mut c = Conn::new(40004, 25);
    c.s2c(b"220 mail.example.com ESMTP\r\n");
    c.c2s(b"EHLO mail.example.com\r\n");
    c.s2c(b"250-mail.example.com\r\n250 SIZE 10240000\r\n");
    c.c2s(b"MAIL FROM:<alice@example.com>\r\n");
    c.s2c(b"250 OK\r\n");
    c.c2s(b"RCPT TO:<bob@example.com>\r\n");
    c.s2c(b"250 OK\r\n");
    c.c2s(b"DATA\r\n");
    c.s2c(b"354 End data with <CR><LF>.<CR><LF>\r\n");
    let data = b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hi Bob\r\n\r\nHello Bob\r\n";
    let msg: Vec<u8> = [&data[..], b".\r\n"].concat();
    let split = 30usize;
    c.c2s(&msg[..split]);
    c.c2s(&msg[split..]);
    c.s2c(b"250 Queued\r\n");
    c.c2s(b"QUIT\r\n");
    c.s2c(b"221 Bye\r\n");
    let cap = c.capture();

    // 220 greeting (frame 3).
    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("smtp"));
    assert_eq!(f3.top_protocol, "smtp");
    assert_eq!(u64_field(f3, "smtp.response.code"), 220);
    assert_eq!(str_field(f3, "smtp.response.parameter"), "mail.example.com ESMTP");
    assert_eq!(f3.info, "220 mail.example.com ESMTP");

    // EHLO command (frame 4).
    let f4 = pkt(&cap, 4);
    assert_eq!(str_field(f4, "smtp.request.command"), "EHLO");
    assert_eq!(str_field(f4, "smtp.req.arg"), "mail.example.com");
    assert_eq!(f4.info, "EHLO mail.example.com");

    // Multi-line 250 reply emitted once (frame 5).
    let f5 = pkt(&cap, 5);
    assert_eq!(u64_field(f5, "smtp.response.code"), 250);
    let param = str_field(f5, "smtp.response.parameter");
    assert!(param.contains("SIZE 10240000"), "param: {}", param);
    assert!(f5.info.starts_with("250 "), "info: {}", f5.info);

    // MAIL FROM / RCPT TO (frames 6 and 8).
    let f6 = pkt(&cap, 6);
    assert_eq!(str_field(f6, "smtp.request.command"), "MAIL");
    assert_eq!(str_field(f6, "smtp.from"), "alice@example.com");
    let f8 = pkt(&cap, 8);
    assert_eq!(str_field(f8, "smtp.request.command"), "RCPT");
    assert_eq!(str_field(f8, "smtp.to"), "bob@example.com");

    // DATA + 354.
    let f10 = pkt(&cap, 10);
    assert_eq!(str_field(f10, "smtp.request.command"), "DATA");
    let f11 = pkt(&cap, 11);
    assert_eq!(u64_field(f11, "smtp.response.code"), 354);

    // DATA message completes on the frame with the terminating "." line (frame 13).
    let f12 = pkt(&cap, 12);
    assert!(!f12.has_protocol("smtp"));
    let f13 = pkt(&cap, 13);
    assert!(f13.has_protocol("smtp"));
    assert_eq!(u64_field(f13, "smtp.data.len"), data.len() as u64);
    assert_eq!(str_field(f13, "smtp.from"), "alice@example.com");
    assert_eq!(str_field(f13, "smtp.to"), "bob@example.com");
    assert_eq!(str_field(f13, "smtp.subject"), "Hi Bob");

    // QUEUED + QUIT + 221.
    assert_eq!(u64_field(pkt(&cap, 14), "smtp.response.code"), 250);
    assert_eq!(str_field(pkt(&cap, 15), "smtp.request.command"), "QUIT");
    assert_eq!(u64_field(pkt(&cap, 16), "smtp.response.code"), 221);

    assert!(cap.findings.iter().any(|f| f.category == "smtp_cleartext"));
}

// ---------------------------------------------------------------------------
// DNS over TCP
// ---------------------------------------------------------------------------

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
    let mut q = dns_name(name);
    q.extend_from_slice(&1u16.to_be_bytes()); // A
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    q
}

fn dns_query() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&0x1a2bu16.to_be_bytes());
    p.extend_from_slice(&0x0100u16.to_be_bytes()); // query, RD
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&dns_qname_only("example.com"));
    p
}

fn dns_response() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&0x1a2bu16.to_be_bytes());
    p.extend_from_slice(&0x8180u16.to_be_bytes()); // response, RD, RA
    p.extend_from_slice(&1u16.to_be_bytes()); // qd
    p.extend_from_slice(&1u16.to_be_bytes()); // an
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&dns_qname_only("example.com"));
    p.extend_from_slice(&[0xc0, 0x0c]);
    p.extend_from_slice(&1u16.to_be_bytes()); // A
    p.extend_from_slice(&1u16.to_be_bytes()); // IN
    p.extend_from_slice(&300u32.to_be_bytes());
    p.extend_from_slice(&4u16.to_be_bytes());
    p.extend_from_slice(&[93, 184, 216, 34]);
    p
}

fn dns_tcp(msg: &[u8]) -> Vec<u8> {
    let mut v = (msg.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(msg);
    v
}

#[test]
fn dns_over_tcp() {
    let mut c = Conn::new(40005, 53);
    let query = dns_tcp(&dns_query());
    // Split the length prefix + message across two segments.
    c.c2s(&query[..10]);
    c.c2s(&query[10..]);
    let resp = dns_tcp(&dns_response());
    c.s2c(&resp);
    let cap = c.capture();

    // Incomplete DNS/TCP message in frame 3: no dns layer.
    let f3 = pkt(&cap, 3);
    assert!(!f3.has_protocol("dns"));

    let f4 = pkt(&cap, 4);
    assert!(f4.has_protocol("dns"));
    assert_eq!(f4.top_protocol, "dns");
    assert_eq!(u64_field(f4, "dns.id"), 0x1a2b);
    assert!(!bool_field(f4, "dns.flags.response"));
    assert_eq!(u64_field(f4, "dns.flags.opcode"), 0);
    assert_eq!(u64_field(f4, "dns.flags.rcode"), 0);
    assert_eq!(u64_field(f4, "dns.count.queries"), 1);
    assert_eq!(u64_field(f4, "dns.count.answers"), 0);
    assert_eq!(str_field(f4, "dns.qry.name"), "example.com");
    assert_eq!(u64_field(f4, "dns.qry.type"), 1);
    assert_eq!(u64_field(f4, "dns.qry.class"), 1);
    assert_eq!(f4.info, "Standard query 0x1a2b A example.com");

    let f5 = pkt(&cap, 5);
    assert!(f5.has_protocol("dns"));
    assert_eq!(u64_field(f5, "dns.id"), 0x1a2b);
    assert!(bool_field(f5, "dns.flags.response"));
    assert_eq!(u64_field(f5, "dns.count.answers"), 1);
    assert_eq!(str_field(f5, "dns.a"), "93.184.216.34");
    assert_eq!(
        f5.info,
        "Standard query response 0x1a2b A example.com A 93.184.216.34"
    );
}

// ---------------------------------------------------------------------------
// SSH
// ---------------------------------------------------------------------------

#[test]
fn ssh_banners_both_directions() {
    let mut c = Conn::new(40006, 22);
    c.s2c(b"SSH-2.0-OpenSSH_8.9\r\n");
    c.c2s(b"SSH-2.0-putty_0.78\r\n");
    let cap = c.capture();

    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("ssh"));
    assert_eq!(f3.top_protocol, "ssh");
    assert_eq!(str_field(f3, "ssh.protocol"), "SSH-2.0-OpenSSH_8.9");
    assert_eq!(str_field(f3, "ssh.version"), "2.0");
    assert_eq!(str_field(f3, "ssh.software"), "OpenSSH_8.9");
    assert_eq!(f3.info, "SSH Protocol: SSH-2.0-OpenSSH_8.9");

    let f4 = pkt(&cap, 4);
    assert_eq!(str_field(f4, "ssh.protocol"), "SSH-2.0-putty_0.78");
    assert_eq!(str_field(f4, "ssh.version"), "2.0");
    assert_eq!(str_field(f4, "ssh.software"), "putty_0.78");
    assert_eq!(f4.info, "SSH Protocol: SSH-2.0-putty_0.78");
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

#[test]
fn smtp_and_mqtt_cleartext_findings() {
    // SMTP on port 25.
    let mut smtp = Conn::new(40007, 25);
    smtp.s2c(b"220 mx.example.com ESMTP\r\n");
    smtp.c2s(b"EHLO client.example.com\r\n");
    let cap_smtp = smtp.capture();
    let finding = cap_smtp
        .findings
        .iter()
        .find(|f| f.category == "smtp_cleartext")
        .unwrap_or_else(|| panic!("smtp_cleartext finding missing: {:?}", cap_smtp.findings));
    assert_eq!(finding.severity, "info");
    assert_eq!(finding.title, "Cleartext SMTP traffic");
    assert_eq!(finding.frames, vec![3, 4]);
    assert!(finding.detail.contains('2'), "detail: {}", finding.detail);

    // SMTP on port 587 also flagged; port 465 is not.
    let mut sub = Conn::new(40008, 587);
    sub.s2c(b"220 mx.example.com ESMTP\r\n");
    let cap_587 = sub.capture();
    assert!(cap_587.findings.iter().any(|f| f.category == "smtp_cleartext"));

    // MQTT on port 1883.
    let mut mqtt = Conn::new(40009, 1883);
    mqtt.c2s(&mqtt_packet(0x10, &{
        let mut b = mqtt_str("MQTT");
        b.push(4);
        b.push(0x02);
        b.extend_from_slice(&30u16.to_be_bytes());
        b.extend_from_slice(&mqtt_str("c1"));
        b
    }));
    let cap_mqtt = mqtt.capture();
    let finding = cap_mqtt
        .findings
        .iter()
        .find(|f| f.category == "mqtt_cleartext")
        .unwrap_or_else(|| panic!("mqtt_cleartext finding missing: {:?}", cap_mqtt.findings));
    assert_eq!(finding.severity, "info");
    assert_eq!(finding.title, "Cleartext MQTT traffic");
    assert_eq!(finding.frames, vec![3]);
}
