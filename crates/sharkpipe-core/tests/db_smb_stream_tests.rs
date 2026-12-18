//! Stream-level tests for M12c: SMB2, PostgreSQL, MySQL, Redis(RESP).
//!
//! Each protocol is tested two ways:
//!  - direct `dissect_stream(ByteStream, ByteStream, &mut Vec<StreamEvent>)`
//!    assertions over synthesized streams with per-frame attribution;
//!  - end-to-end `Capture::from_raw` over synthetic Ethernet/IPv4/TCP frames
//!    (with payloads split across segments), asserting fields on the completing
//!    frame, invariants and deterministic output.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::dissect::{mysql, pgsql, redis, smb2};
use sharkpipe_core::stream::{ByteStream, StreamEvent};
use sharkpipe_core::types::{FieldValue, Packet, RawFrame, Severity};
use sharkpipe_core::Capture;

// ---------------------------------------------------------------------------
// StreamEvent field helpers
// ---------------------------------------------------------------------------

fn field_u64(ev: &StreamEvent, name: &str) -> Option<u64> {
    ev.layer
        .fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| match f.value {
            FieldValue::U64(v) => Some(v),
            _ => None,
        })
}

fn field_str(ev: &StreamEvent, name: &str) -> Option<String> {
    ev.layer
        .fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| f.value.as_str().map(|s| s.to_string()))
}

fn field_bool(ev: &StreamEvent, name: &str) -> Option<bool> {
    ev.layer
        .fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| match f.value {
            FieldValue::Bool(v) => Some(v),
            _ => None,
        })
}

fn ev_at<'a>(events: &'a [StreamEvent], frame: u32) -> Vec<&'a StreamEvent> {
    events.iter().filter(|e| e.frame == frame).collect()
}

fn has_note(ev: &StreamEvent, substr: &str) -> bool {
    ev.layer
        .expert
        .iter()
        .any(|x| x.severity == Severity::Note && x.message.contains(substr))
}

// ---------------------------------------------------------------------------
// SMB2 builders
// ---------------------------------------------------------------------------

fn netbios(body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut v = vec![
        0x00,
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ];
    v.extend_from_slice(body);
    v
}

#[allow(clippy::too_many_arguments)]
fn smb2_header(
    cmd: u16,
    flags: u32,
    status: u32,
    message_id: u64,
    tid: u32,
    session_id: u64,
    next_command: u32,
) -> Vec<u8> {
    let mut h = Vec::with_capacity(64);
    h.extend_from_slice(&[0xFE, b'S', b'M', b'B']);
    h.extend_from_slice(&64u16.to_le_bytes()); // structure size
    h.extend_from_slice(&1u16.to_le_bytes()); // credit charge
    h.extend_from_slice(&status.to_le_bytes());
    h.extend_from_slice(&cmd.to_le_bytes());
    h.extend_from_slice(&1u16.to_le_bytes()); // credit
    h.extend_from_slice(&flags.to_le_bytes());
    h.extend_from_slice(&next_command.to_le_bytes());
    h.extend_from_slice(&message_id.to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes()); // reserved
    h.extend_from_slice(&tid.to_le_bytes());
    h.extend_from_slice(&session_id.to_le_bytes());
    h.extend_from_slice(&[0u8; 16]); // signature
    assert_eq!(h.len(), 64);
    h
}

fn smb2_negotiate_req(msg_id: u64, dialects: &[u16]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&36u16.to_le_bytes()); // structure size
    body.extend_from_slice(&(dialects.len() as u16).to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes()); // security mode
    body.extend_from_slice(&0u16.to_le_bytes()); // reserved
    body.extend_from_slice(&0x7fu32.to_le_bytes()); // capabilities
    body.extend_from_slice(&[0u8; 16]); // client guid
    body.extend_from_slice(&0u32.to_le_bytes()); // negotiate context offset
    body.extend_from_slice(&0u16.to_le_bytes()); // negotiate context count
    body.extend_from_slice(&0u16.to_le_bytes()); // reserved2
    assert_eq!(body.len(), 36);
    for d in dialects {
        body.extend_from_slice(&d.to_le_bytes());
    }
    let mut msg = smb2_header(0, 0, 0, msg_id, 0, 0, 0);
    msg.extend_from_slice(&body);
    msg
}

fn smb2_negotiate_resp(msg_id: u64, dialect: u16, status: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&65u16.to_le_bytes()); // structure size
    body.extend_from_slice(&1u16.to_le_bytes()); // security mode
    body.extend_from_slice(&dialect.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // negotiate context count
    body.extend_from_slice(&[0u8; 16]); // server guid
    body.extend_from_slice(&0u32.to_le_bytes()); // capabilities
    body.extend_from_slice(&[0u8; 12]); // max trans/read/write sizes
    body.extend_from_slice(&[0u8; 16]); // system time + start time
    body.extend_from_slice(&0u16.to_le_bytes()); // security buffer offset
    body.extend_from_slice(&0u16.to_le_bytes()); // security buffer length
    body.extend_from_slice(&0u32.to_le_bytes()); // negotiate context offset
    assert_eq!(body.len(), 64);
    let mut msg = smb2_header(0, 0x01, status, msg_id, 0, 0, 0);
    msg.extend_from_slice(&body);
    msg
}

fn smb2_create_req(msg_id: u64, tid: u32, session_id: u64, name: &str) -> Vec<u8> {
    let utf16: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let mut body = vec![0u8; 56];
    body[0..2].copy_from_slice(&57u16.to_le_bytes()); // structure size
    let name_off = 64 + 56; // relative to SMB2 header start
    body[44..46].copy_from_slice(&(name_off as u16).to_le_bytes());
    body[46..48].copy_from_slice(&(utf16.len() as u16).to_le_bytes());
    let mut msg = smb2_header(5, 0, 0, msg_id, tid, session_id, 0);
    msg.extend_from_slice(&body);
    msg.extend_from_slice(&utf16);
    msg
}

fn smb2_create_resp(msg_id: u64, tid: u32, session_id: u64, status: u32) -> Vec<u8> {
    // Body is irrelevant to our parser; 88 zero bytes gives realistic size.
    let mut msg = smb2_header(5, 0x01, status, msg_id, tid, session_id, 0);
    msg.extend_from_slice(&[0u8; 88]);
    msg
}

#[test]
fn smb2_looks_like() {
    let mut p = netbios(&smb2_negotiate_req(0, &[0x0311]));
    assert!(smb2::looks_like(&p));
    // SMB1 magic via NetBIOS session header.
    let mut smb1 = vec![0xFF, b'S', b'M', b'B'];
    smb1.extend_from_slice(&[0u8; 32]);
    assert!(smb2::looks_like(&netbios(&smb1)));
    // Wrong type byte, short input, random data.
    p[0] = 0x01;
    assert!(!smb2::looks_like(&p));
    assert!(!smb2::looks_like(b"\x00\x00\x00\x02\xFE"));
    assert!(!smb2::looks_like(b"GET / HTTP/1.1"));
}

#[test]
fn smb2_negotiate_and_create_direct() {
    let mut c2s = ByteStream::new();
    let mut s2c = ByteStream::new();

    // Negotiate request split across frames 1 and 2: dialects 3.0 and 3.1.1.
    let neg = netbios(&smb2_negotiate_req(0, &[0x0300, 0x0311]));
    let split = neg.len() - 2;
    c2s.push(1, &neg[..split]);
    c2s.push(2, &neg[split..]);

    // CREATE request with a UTF-16LE filename on frame 3.
    c2s.push(3, &netbios(&smb2_create_req(1, 7, 0x1234, "docs/report.txt")));

    // Our own negotiate response on frame 4.
    s2c.push(4, &netbios(&smb2_negotiate_resp(0, 0x0311, 0)));

    let mut events = Vec::new();
    smb2::dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 3, "events: {:?}", events.iter().map(|e| (e.frame, e.info.clone())).collect::<Vec<_>>());

    // Frame 1 has no event (incomplete message).
    assert!(ev_at(&events, 1).is_empty());

    let e2 = ev_at(&events, 2);
    assert_eq!(e2.len(), 1);
    let e2 = e2[0];
    assert_eq!(e2.layer.protocol, "smb2");
    assert_eq!(field_u64(e2, "smb2.cmd"), Some(0));
    assert_eq!(field_bool(e2, "smb2.flags.response"), Some(false));
    assert_eq!(field_u64(e2, "smb2.message_id"), Some(0));
    assert_eq!(field_str(e2, "smb2.dialect"), Some("3.1.1".to_string()));
    assert!(field_str(e2, "smb2.status").is_none(), "no status on requests");
    assert_eq!(e2.info.as_deref(), Some("Negotiate Request, dialect=3.1.1"));

    let e3 = ev_at(&events, 3)[0];
    assert_eq!(field_u64(e3, "smb2.cmd"), Some(5));
    assert_eq!(field_u64(e3, "smb2.message_id"), Some(1));
    assert_eq!(field_u64(e3, "smb2.tid"), Some(7));
    assert_eq!(field_u64(e3, "smb2.session_id"), Some(0x1234));
    assert_eq!(field_str(e3, "smb2.filename"), Some("docs/report.txt".to_string()));
    assert_eq!(e3.info.as_deref(), Some("Create Request, name=docs/report.txt"));

    let e4 = ev_at(&events, 4)[0];
    assert_eq!(field_u64(e4, "smb2.cmd"), Some(0));
    assert_eq!(field_bool(e4, "smb2.flags.response"), Some(true));
    assert_eq!(field_str(e4, "smb2.status"), Some("0x00000000".to_string()));
    assert_eq!(field_str(e4, "smb2.dialect"), Some("3.1.1".to_string()));
    assert_eq!(
        e4.info.as_deref(),
        Some("Negotiate Response, status=0x00000000, dialect=3.1.1")
    );
}

#[test]
fn smb2_compound_and_error_response() {
    let mut c2s = ByteStream::new();
    let mut s2c = ByteStream::new();

    // Compound: two chained messages in one NetBIOS frame.
    let mut m1 = smb2_negotiate_req(5, &[0x0210]);
    let m2 = smb2_create_req(6, 2, 0x99, "a.txt");
    let first_len = m1.len() as u32;
    m1[20..24].copy_from_slice(&first_len.to_le_bytes()); // next_command
    let mut combined = m1;
    combined.extend_from_slice(&m2);
    c2s.push(1, &netbios(&combined));

    // Error response (STATUS_OBJECT_NAME_NOT_FOUND).
    s2c.push(2, &netbios(&smb2_create_resp(6, 2, 0x99, 0xC000_0034)));

    let mut events = Vec::new();
    smb2::dissect_stream(&c2s, &s2c, &mut events);
    let e1 = ev_at(&events, 1);
    assert_eq!(e1.len(), 2);
    assert_eq!(field_u64(e1[0], "smb2.cmd"), Some(0));
    assert_eq!(field_str(e1[0], "smb2.dialect"), Some("2.1".to_string()));
    assert_eq!(field_u64(e1[1], "smb2.cmd"), Some(5));
    assert_eq!(field_str(e1[1], "smb2.filename"), Some("a.txt".to_string()));

    let e2 = ev_at(&events, 2)[0];
    assert_eq!(field_str(e2, "smb2.status"), Some("0xC0000034".to_string()));
    assert_eq!(field_bool(e2, "smb2.flags.response"), Some(true));
    assert_eq!(e2.info.as_deref(), Some("Create Response, status=0xC0000034"));
}

#[test]
fn smb2_smb1_noted_not_parsed() {
    let mut c2s = ByteStream::new();
    let s2c = ByteStream::new();
    let mut smb1 = vec![0xFF, b'S', b'M', b'B'];
    smb1.extend_from_slice(&[0u8; 32]);
    c2s.push(1, &netbios(&smb1));
    let mut events = Vec::new();
    smb2::dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 1);
    assert!(has_note(&events[0], "SMB1"));
    assert!(events[0].layer.fields.is_empty());
}

#[test]
fn smb2_truncated_and_malformed_dont_panic() {
    let mut c2s = ByteStream::new();
    let s2c = ByteStream::new();
    // Complete negotiate, then a NetBIOS header claiming 200 bytes with only 10.
    let good = netbios(&smb2_negotiate_req(0, &[0x0300]));
    c2s.push(1, &good);
    c2s.push(2, &[0x00, 0x00, 0x00, 200, 0xFE, b'S', b'M', b'B', 0, 0]);
    let mut events = Vec::new();
    smb2::dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].frame, 1);

    // Garbage bytes everywhere must not panic.
    for junk in [
        &b"\x00"[..],
        &b"\x00\x00\x00\x04\xFE SMB"[..],
        &b"\x00\x00\x00\x40"[..],
        &[0xFF; 100][..],
    ] {
        let mut s = ByteStream::new();
        s.push(9, junk);
        let mut evs = Vec::new();
        smb2::dissect_stream(&s, &ByteStream::new(), &mut evs);
        let _ = evs;
    }
    // A 64-byte SMB2 header claiming a CREATE name out of bounds: no panic.
    let mut msg = smb2_header(5, 0, 0, 1, 0, 0, 0);
    msg.extend_from_slice(&[0u8; 48]);
    msg[64 + 44..64 + 46].copy_from_slice(&60000u16.to_le_bytes());
    msg[64 + 46..64 + 48].copy_from_slice(&100u16.to_le_bytes());
    let mut s = ByteStream::new();
    s.push(3, &netbios(&msg));
    let mut evs = Vec::new();
    smb2::dissect_stream(&s, &ByteStream::new(), &mut evs);
    assert_eq!(evs.len(), 1);
    assert!(field_str(&evs[0], "smb2.filename").is_none());
}

// ---------------------------------------------------------------------------
// PostgreSQL builders
// ---------------------------------------------------------------------------

fn pg_startup(user: &str, db: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_be_bytes()); // length placeholder
    body.extend_from_slice(&196_608u32.to_be_bytes()); // protocol 3.0
    for (k, v) in [("user", user), ("database", db), ("application_name", "psql")] {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let len = body.len() as u32;
    body[0..4].copy_from_slice(&len.to_be_bytes());
    body
}

fn pg_msg(ty: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![ty];
    v.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn pg_error_payload(msg: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(b'S');
    p.extend_from_slice(b"ERROR\0");
    p.push(b'C');
    p.extend_from_slice(b"42P01\0");
    p.push(b'M');
    p.extend_from_slice(msg.as_bytes());
    p.push(0);
    p.push(0);
    p
}

#[test]
fn pgsql_startup_query_and_replies_direct() {
    let mut c2s = ByteStream::new();
    let mut s2c = ByteStream::new();

    let startup = pg_startup("alice", "testdb");
    c2s.push(1, &startup);

    let q = pg_msg(b'Q', b"SELECT 1\0");
    c2s.push(2, &q[..3]); // incomplete (type + 2 length bytes)
    c2s.push(3, &q[3..]); // completes on frame 3

    s2c.push(4, &pg_msg(b'R', &0u32.to_be_bytes())); // AuthenticationOk
    s2c.push(5, &pg_msg(b'Z', b"I")); // ReadyForQuery
    s2c.push(6, &pg_msg(b'E', &pg_error_payload("relation \"x\" does not exist")));

    let mut events = Vec::new();
    pgsql::dissect_stream(&c2s, &s2c, &mut events);

    let e1 = ev_at(&events, 1)[0];
    assert_eq!(e1.layer.protocol, "pgsql");
    assert_eq!(field_str(e1, "pgsql.type"), Some("Startup".to_string()));
    assert_eq!(field_u64(e1, "pgsql.length"), Some(startup.len() as u64));
    assert_eq!(field_str(e1, "pgsql.user"), Some("alice".to_string()));
    assert_eq!(field_str(e1, "pgsql.database"), Some("testdb".to_string()));
    assert_eq!(e1.info.as_deref(), Some("Startup user=alice database=testdb"));

    assert!(ev_at(&events, 2).is_empty());

    let e3 = ev_at(&events, 3)[0];
    assert_eq!(field_str(e3, "pgsql.type"), Some("Q".to_string()));
    assert_eq!(field_u64(e3, "pgsql.length"), Some(13)); // 4 + len("SELECT 1\0")
    assert_eq!(field_str(e3, "pgsql.query"), Some("SELECT 1".to_string()));
    assert_eq!(e3.info.as_deref(), Some("SimpleQuery: SELECT 1"));

    let e4 = ev_at(&events, 4)[0];
    assert_eq!(field_str(e4, "pgsql.type"), Some("R".to_string()));
    assert_eq!(e4.info.as_deref(), Some("Authentication"));

    let e5 = ev_at(&events, 5)[0];
    assert_eq!(field_str(e5, "pgsql.type"), Some("Z".to_string()));
    assert_eq!(e5.info.as_deref(), Some("ReadyForQuery"));

    let e6 = ev_at(&events, 6)[0];
    assert_eq!(field_str(e6, "pgsql.type"), Some("E".to_string()));
    assert_eq!(
        e6.info.as_deref(),
        Some("ErrorResponse: relation \"x\" does not exist")
    );
    assert!(has_note(e6, "relation"));
}

#[test]
fn pgsql_ssl_request_and_binary_tail() {
    let mut c2s = ByteStream::new();
    let s2c = ByteStream::new();
    let mut ssl = 8u32.to_be_bytes().to_vec();
    ssl.extend_from_slice(&80_877_103u32.to_be_bytes());
    c2s.push(1, &ssl);
    // TLS ClientHello-like bytes after the SSLRequest: unknown type -> one note.
    c2s.push(2, &[0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00]);
    let mut events = Vec::new();
    pgsql::dissect_stream(&c2s, &s2c, &mut events);

    let e1 = ev_at(&events, 1)[0];
    assert_eq!(field_str(e1, "pgsql.type"), Some("SSLRequest".to_string()));
    assert_eq!(field_u64(e1, "pgsql.length"), Some(8));
    assert!(field_str(e1, "pgsql.query").is_none());
    assert_eq!(e1.info.as_deref(), Some("SSLRequest"));

    assert_eq!(events.len(), 2);
    let e2 = events.iter().find(|e| e.frame == 2).unwrap();
    assert!(has_note(e2, "Unrecognized PostgreSQL message type"));
}

#[test]
fn pgsql_truncated_and_malformed_dont_panic() {
    // Truncated tail after a valid message: only the valid message is emitted.
    let mut c2s = ByteStream::new();
    c2s.push(1, &pg_startup("bob", "db"));
    // Q message header claims 100 bytes of payload but stream ends early.
    let mut partial = vec![b'Q'];
    partial.extend_from_slice(&104u32.to_be_bytes());
    partial.extend_from_slice(b"SELECT tru");
    c2s.push(2, &partial);
    // Nothing else.
    let mut events = Vec::new();
    pgsql::dissect_stream(&c2s, &ByteStream::new(), &mut events);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].frame, 1);

    // Malformed length (< 4) and random bytes: no panic.
    for junk in [
        &b"Q\x00\x00\x00\x01"[..],
        &b"\x16\x03\x01\x02\x00\x01\x00"[..],
        &[0u8; 3][..],
        &b"Z"[..],
    ] {
        let mut s = ByteStream::new();
        s.push(5, junk);
        let mut evs = Vec::new();
        pgsql::dissect_stream(&s, &ByteStream::new(), &mut evs);
        let _ = evs;
    }
}

// ---------------------------------------------------------------------------
// MySQL builders
// ---------------------------------------------------------------------------

fn mysql_packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut v = vec![
        (len & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        ((len >> 16) & 0xff) as u8,
        seq,
    ];
    v.extend_from_slice(payload);
    v
}

fn mysql_handshake() -> Vec<u8> {
    let mut p = Vec::new();
    p.push(0x0a); // protocol version 10
    p.extend_from_slice(b"8.0.32\0");
    p.extend_from_slice(&42u32.to_le_bytes()); // connection id
    p.extend_from_slice(b"12345678"); // auth-plugin-data-part-1
    p.push(0); // filler
    p.extend_from_slice(&0xf7ffu16.to_le_bytes()); // capability flags lower
    p.push(255); // charset
    p.extend_from_slice(&2u16.to_le_bytes()); // status flags
    p.extend_from_slice(&0x81ffu16.to_le_bytes()); // capability flags upper
    p.push(21); // auth plugin data length
    p.extend_from_slice(&[0u8; 10]); // reserved
    mysql_packet(0, &p)
}

fn mysql_handshake_response(user: &str, db: Option<&str>) -> Vec<u8> {
    let mut caps: u32 = 0x0000_0200 | 0x0000_8000 | 0x0008_0000; // PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH
    if db.is_some() {
        caps |= 0x0000_0008; // CLIENT_CONNECT_WITH_DB
    }
    let mut p = Vec::new();
    p.extend_from_slice(&caps.to_le_bytes());
    p.extend_from_slice(&0x0100_0000u32.to_le_bytes()); // max packet size
    p.push(33); // charset utf8
    p.extend_from_slice(&[0u8; 23]); // filler
    p.extend_from_slice(user.as_bytes());
    p.push(0);
    p.push(0); // empty auth response length
    if let Some(d) = db {
        p.extend_from_slice(d.as_bytes());
        p.push(0);
    }
    mysql_packet(1, &p)
}

#[test]
fn mysql_handshake_and_query_direct() {
    let mut c2s = ByteStream::new();
    let mut s2c = ByteStream::new();

    let hs = mysql_handshake();
    s2c.push(1, &hs);
    let resp = mysql_handshake_response("app", Some("shop"));
    c2s.push(2, &resp);
    s2c.push(3, &mysql_packet(2, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])); // OK

    let mut qpayload = vec![0x03];
    qpayload.extend_from_slice(b"SELECT * FROM users");
    let q = mysql_packet(0, &qpayload);
    let split = 6;
    c2s.push(4, &q[..split]); // split header/payload across frames
    c2s.push(5, &q[split..]);

    let mut err = vec![0xff];
    err.extend_from_slice(&1146u16.to_le_bytes());
    err.extend_from_slice(b"#42S02");
    err.extend_from_slice(b"Table 'shop.missing' doesn't exist");
    s2c.push(6, &mysql_packet(1, &err));

    c2s.push(7, &mysql_packet(0, &[0x0e])); // COM_PING

    let mut events = Vec::new();
    mysql::dissect_stream(&c2s, &s2c, &mut events);

    let e1 = ev_at(&events, 1)[0];
    assert_eq!(e1.layer.protocol, "mysql");
    assert_eq!(field_u64(e1, "mysql.packet_length"), Some((hs.len() - 4) as u64));
    assert_eq!(field_u64(e1, "mysql.packet_number"), Some(0));
    assert_eq!(e1.info.as_deref(), Some("Server Greeting, version=8.0.32"));
    assert!(field_u64(e1, "mysql.command").is_none());

    let e2 = ev_at(&events, 2)[0];
    assert_eq!(field_u64(e2, "mysql.packet_length"), Some((resp.len() - 4) as u64));
    assert_eq!(field_u64(e2, "mysql.packet_number"), Some(1));
    assert_eq!(field_str(e2, "mysql.user"), Some("app".to_string()));
    assert_eq!(field_str(e2, "mysql.db"), Some("shop".to_string()));
    assert!(field_u64(e2, "mysql.command").is_none());
    assert_eq!(e2.info.as_deref(), Some("Handshake Response user=app db=shop"));

    let e3 = ev_at(&events, 3)[0];
    assert_eq!(field_u64(e3, "mysql.packet_number"), Some(2));
    assert_eq!(e3.info.as_deref(), Some("Server response (7 bytes)"));
    assert!(e3.layer.expert.is_empty());

    // Frame 4 is incomplete (payload length not reached).
    assert!(ev_at(&events, 4).is_empty());

    let e5 = ev_at(&events, 5)[0];
    assert_eq!(field_u64(e5, "mysql.command"), Some(3));
    assert_eq!(field_u64(e5, "mysql.packet_number"), Some(0));
    assert_eq!(field_str(e5, "mysql.query"), Some("SELECT * FROM users".to_string()));
    assert_eq!(e5.info.as_deref(), Some("COM_QUERY: SELECT * FROM users"));

    let e6 = ev_at(&events, 6)[0];
    assert_eq!(e6.info.as_deref(), Some("ERR 1146 Table 'shop.missing' doesn't exist"));
    assert!(has_note(e6, "1146"));

    let e7 = ev_at(&events, 7)[0];
    assert_eq!(field_u64(e7, "mysql.command"), Some(0x0e));
    assert_eq!(e7.info.as_deref(), Some("COM_PING"));
}

#[test]
fn mysql_init_db_and_truncated_tail() {
    let mut c2s = ByteStream::new();
    let s2c = ByteStream::new();
    // No handshake seen: first client packet is treated as a command.
    let mut p = vec![0x02]; // COM_INIT_DB
    p.extend_from_slice(b"analytics");
    c2s.push(1, &mysql_packet(0, &p));
    // Truncated tail: header claims 50 bytes, only 4 present.
    c2s.push(2, &[50, 0, 0, 0, 0x03, b'S', b'E', b'L']);
    let mut events = Vec::new();
    mysql::dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 1);
    let e1 = &events[0];
    assert_eq!(field_u64(e1, "mysql.command"), Some(0x02));
    assert_eq!(field_str(e1, "mysql.db"), Some("analytics".to_string()));
    assert_eq!(e1.info.as_deref(), Some("COM_INIT_DB analytics"));

    // Garbage (e.g. 0xffffff max-packet marker) must not panic.
    let mut s = ByteStream::new();
    s.push(3, &[0xff, 0xff, 0xff, 0x00, 0x03]);
    let mut evs = Vec::new();
    mysql::dissect_stream(&s, &ByteStream::new(), &mut evs);
    assert!(evs.is_empty());
}

// ---------------------------------------------------------------------------
// Redis builders
// ---------------------------------------------------------------------------

fn resp_array(args: &[&str]) -> Vec<u8> {
    let mut v = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        v.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        v.extend_from_slice(a.as_bytes());
        v.extend_from_slice(b"\r\n");
    }
    v
}

#[test]
fn redis_commands_and_error_direct() {
    let mut c2s = ByteStream::new();
    let mut s2c = ByteStream::new();

    c2s.push(1, &resp_array(&["set", "greeting", "hello"]));
    s2c.push(2, b"+OK\r\n");
    let get = resp_array(&["GET", "greeting"]);
    c2s.push(3, &get[..5]); // incomplete array
    c2s.push(4, &get[5..]);
    s2c.push(5, b"$5\r\nhello\r\n");
    c2s.push(6, &resp_array(&["SELECT", "2"]));
    s2c.push(7, b"-ERR unknown command 'bad'\r\n");
    c2s.push(8, b"PING\r\n"); // inline command
    s2c.push(9, b":1\r\n");

    let mut events = Vec::new();
    redis::dissect_stream(&c2s, &s2c, &mut events);

    // Only client commands + error replies are emitted; the client direction
    // is dissected first, then the server direction (frames 1,4,6 then 7,8).
    let frames: Vec<u32> = events.iter().map(|e| e.frame).collect();
    assert_eq!(frames, vec![1, 4, 6, 8, 7]);

    let e1 = ev_at(&events, 1)[0];
    assert_eq!(e1.layer.protocol, "redis");
    assert_eq!(field_str(e1, "redis.command"), Some("SET".to_string()));
    assert_eq!(field_str(e1, "redis.args"), Some("greeting hello".to_string()));
    assert!(field_u64(e1, "redis.db").is_none());
    assert_eq!(e1.info.as_deref(), Some("SET greeting hello"));

    let e4 = ev_at(&events, 4)[0];
    assert_eq!(field_str(e4, "redis.command"), Some("GET".to_string()));
    assert_eq!(field_str(e4, "redis.args"), Some("greeting".to_string()));

    let e6 = ev_at(&events, 6)[0];
    assert_eq!(field_str(e6, "redis.command"), Some("SELECT".to_string()));
    assert_eq!(field_u64(e6, "redis.db"), Some(2));
    assert_eq!(field_str(e6, "redis.args"), Some("2".to_string()));

    let e7 = ev_at(&events, 7)[0];
    assert_eq!(
        field_str(e7, "redis.error"),
        Some("ERR unknown command 'bad'".to_string())
    );
    assert!(field_str(e7, "redis.command").is_none());
    assert_eq!(e7.info.as_deref(), Some("Error: ERR unknown command 'bad'"));

    let e8 = ev_at(&events, 8)[0];
    assert_eq!(field_str(e8, "redis.command"), Some("PING".to_string()));
    assert!(field_str(e8, "redis.args").is_none());
    assert_eq!(e8.info.as_deref(), Some("PING"));
}

#[test]
fn redis_long_args_truncated_and_tails_safe() {
    // Long argument is truncated to 512 chars + ellipsis.
    let big = "x".repeat(600);
    let mut c2s = ByteStream::new();
    c2s.push(1, &resp_array(&["SET", "k", &big]));
    let mut events = Vec::new();
    redis::dissect_stream(&c2s, &ByteStream::new(), &mut events);
    assert_eq!(events.len(), 1);
    let args = field_str(&events[0], "redis.args").unwrap();
    assert_eq!(args.chars().count(), 513);
    assert!(args.ends_with('\u{2026}'));
    assert!(args.starts_with("k xxx"));

    // Truncated tails: partial array, bad bulk length, and garbage.
    let partial = &resp_array(&["SET", "a", "b"])[..9];
    let mut c2s2 = ByteStream::new();
    c2s2.push(2, partial);
    let mut events = Vec::new();
    redis::dissect_stream(&c2s2, &ByteStream::new(), &mut events);
    assert!(events.is_empty());

    for junk in [
        &b"*2\r\n$3\r\nSE"[..],
        &b"$abc\r\n"[..],
        &b"*2\r\n"[..],
        &b"\x00\x01\x02\x03"[..],
        &b"*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n"[..],
    ] {
        let mut s = ByteStream::new();
        s.push(3, junk);
        let mut evs = Vec::new();
        redis::dissect_stream(&s, &ByteStream::new(), &mut evs);
        let _ = evs;
    }

    // Server truncated reply tail after an error: error emitted, tail ignored.
    let mut s2c = ByteStream::new();
    s2c.push(1, b"-ERR boom\r\n*2\r\n$3\r\n$xx");
    let mut events = Vec::new();
    redis::dissect_stream(&ByteStream::new(), &s2c, &mut events);
    assert_eq!(events.len(), 1);
    assert_eq!(field_str(&events[0], "redis.error"), Some("ERR boom".to_string()));
}

// ---------------------------------------------------------------------------
// End-to-end capture helpers (Ethernet/IPv4/TCP)
// ---------------------------------------------------------------------------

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
        self.frames.push(raw(n, data));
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

fn assert_deterministic(cap1: &Capture, cap2: &Capture) {
    assert_eq!(
        serde_json::to_string(&cap1.frames).unwrap(),
        serde_json::to_string(&cap2.frames).unwrap(),
        "capture output must be deterministic"
    );
}

// ---------------------------------------------------------------------------
// End-to-end: SMB2
// ---------------------------------------------------------------------------

fn smb2_conn() -> Conn {
    let mut c = Conn::new(41001, 445);
    let neg = netbios(&smb2_negotiate_req(0, &[0x0300, 0x0311]));
    let split = 20;
    c.c2s(&neg[..split]);
    c.c2s(&neg[split..]); // completes on frame 4
    c.s2c(&netbios(&smb2_negotiate_resp(0, 0x0311, 0))); // frame 5
    c.c2s(&netbios(&smb2_create_req(1, 7, 0x1234, "work/report.docx"))); // frame 6
    c.s2c(&netbios(&smb2_create_resp(1, 7, 0x1234, 0xC000_0034))); // frame 7
    c
}

#[test]
fn smb2_end_to_end_capture() {
    let cap = smb2_conn().capture();

    // Incomplete negotiate in frame 3: no smb2 layer yet.
    let f3 = pkt(&cap, 3);
    assert!(!f3.has_protocol("smb2"));
    assert_eq!(f3.top_protocol, "data");

    // Completing frame 4 carries the negotiate request.
    let f4 = pkt(&cap, 4);
    assert!(f4.has_protocol("smb2"));
    assert_eq!(f4.top_protocol, "smb2");
    assert!(f4.display("frame.protocols").unwrap().contains("smb2"));
    assert_eq!(u64_field(f4, "smb2.cmd"), 0);
    assert!(!bool_field(f4, "smb2.flags.response"));
    assert_eq!(str_field(f4, "smb2.dialect"), "3.1.1");
    assert_eq!(u64_field(f4, "smb2.message_id"), 0);
    assert_eq!(f4.info, "Negotiate Request, dialect=3.1.1");
    let layer = f4.layer("smb2").unwrap();
    assert!(layer.fields.iter().all(|f| f.protocol == "smb2"));

    let f5 = pkt(&cap, 5);
    assert!(bool_field(f5, "smb2.flags.response"));
    assert_eq!(str_field(f5, "smb2.status"), "0x00000000");
    assert_eq!(str_field(f5, "smb2.dialect"), "3.1.1");

    let f6 = pkt(&cap, 6);
    assert_eq!(u64_field(f6, "smb2.cmd"), 5);
    assert_eq!(u64_field(f6, "smb2.tid"), 7);
    assert_eq!(u64_field(f6, "smb2.session_id"), 0x1234);
    assert_eq!(str_field(f6, "smb2.filename"), "work/report.docx");
    assert_eq!(f6.info, "Create Request, name=work/report.docx");

    let f7 = pkt(&cap, 7);
    assert_eq!(str_field(f7, "smb2.status"), "0xC0000034");
    assert_eq!(f7.info, "Create Response, status=0xC0000034");

    // Determinism: building the same capture twice gives identical output.
    let cap2 = smb2_conn().capture();
    assert_deterministic(&cap, &cap2);
}

// ---------------------------------------------------------------------------
// End-to-end: PostgreSQL
// ---------------------------------------------------------------------------

fn pgsql_conn() -> Conn {
    let mut c = Conn::new(41002, 5432);
    c.c2s(&pg_startup("alice", "testdb")); // frame 3
    c.s2c(&pg_msg(b'R', &0u32.to_be_bytes())); // frame 4
    c.s2c(&pg_msg(b'Z', b"I")); // frame 5
    let q = pg_msg(b'Q', b"SELECT * FROM orders\0");
    let split = 7;
    c.c2s(&q[..split]); // frame 6 (incomplete)
    c.c2s(&q[split..]); // frame 7 (completing)
    let err = pg_msg(b'E', &pg_error_payload("relation \"orders\" does not exist"));
    let split = 10;
    c.s2c(&err[..split]); // frame 8 (incomplete)
    c.s2c(&err[split..]); // frame 9 (completing)
    c
}

#[test]
fn pgsql_end_to_end_capture() {
    let cap = pgsql_conn().capture();

    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("pgsql"));
    assert_eq!(f3.top_protocol, "pgsql");
    assert_eq!(str_field(f3, "pgsql.type"), "Startup");
    assert_eq!(str_field(f3, "pgsql.user"), "alice");
    assert_eq!(str_field(f3, "pgsql.database"), "testdb");
    assert_eq!(f3.info, "Startup user=alice database=testdb");

    let f4 = pkt(&cap, 4);
    assert_eq!(str_field(f4, "pgsql.type"), "R");
    assert_eq!(f4.info, "Authentication");

    let f5 = pkt(&cap, 5);
    assert_eq!(str_field(f5, "pgsql.type"), "Z");

    // Incomplete query does not emit; completing frame 7 does.
    assert!(!pkt(&cap, 6).has_protocol("pgsql"));
    let f7 = pkt(&cap, 7);
    assert_eq!(str_field(f7, "pgsql.type"), "Q");
    assert_eq!(str_field(f7, "pgsql.query"), "SELECT * FROM orders");
    assert_eq!(u64_field(f7, "pgsql.length"), 4 + 21);
    assert_eq!(f7.info, "SimpleQuery: SELECT * FROM orders");

    // Error response split across frames 8/9 completes on frame 9.
    assert!(!pkt(&cap, 8).has_protocol("pgsql"));
    let f9 = pkt(&cap, 9);
    assert_eq!(str_field(f9, "pgsql.type"), "E");
    assert_eq!(
        f9.info,
        "ErrorResponse: relation \"orders\" does not exist"
    );
    assert!(!f9.expert.is_empty());
    // Reassembled layers must not break tiling invariants.
    assert!(cap.invariants.ok);

    let cap2 = pgsql_conn().capture();
    assert_deterministic(&cap, &cap2);
}

// ---------------------------------------------------------------------------
// End-to-end: MySQL
// ---------------------------------------------------------------------------

fn mysql_conn() -> Conn {
    let mut c = Conn::new(41003, 3306);
    c.s2c(&mysql_handshake()); // frame 3
    c.c2s(&mysql_handshake_response("root", Some("shop"))); // frame 4
    c.s2c(&mysql_packet(2, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])); // frame 5 (OK)
    let mut qpayload = vec![0x03];
    qpayload.extend_from_slice(b"SELECT id FROM items WHERE price > 10");
    let q = mysql_packet(0, &qpayload);
    let split = 12;
    c.c2s(&q[..split]); // frame 6 (incomplete)
    c.c2s(&q[split..]); // frame 7 (completing)
    let mut err = vec![0xff];
    err.extend_from_slice(&1064u16.to_le_bytes());
    err.extend_from_slice(b"#42000");
    err.extend_from_slice(b"You have an error in your SQL syntax");
    c.s2c(&mysql_packet(1, &err)); // frame 8
    c
}

#[test]
fn mysql_end_to_end_capture() {
    let cap = mysql_conn().capture();

    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("mysql"));
    assert_eq!(f3.top_protocol, "mysql");
    assert_eq!(f3.info, "Server Greeting, version=8.0.32");
    assert_eq!(u64_field(f3, "mysql.packet_number"), 0);

    let f4 = pkt(&cap, 4);
    assert_eq!(str_field(f4, "mysql.user"), "root");
    assert_eq!(str_field(f4, "mysql.db"), "shop");
    assert_eq!(f4.info, "Handshake Response user=root db=shop");

    let f5 = pkt(&cap, 5);
    assert_eq!(u64_field(f5, "mysql.packet_number"), 2);
    assert_eq!(f5.info, "Server response (7 bytes)");

    assert!(!pkt(&cap, 6).has_protocol("mysql"));
    let f7 = pkt(&cap, 7);
    assert_eq!(u64_field(f7, "mysql.command"), 3);
    assert_eq!(
        str_field(f7, "mysql.query"),
        "SELECT id FROM items WHERE price > 10"
    );
    assert_eq!(f7.info, "COM_QUERY: SELECT id FROM items WHERE price > 10");

    let f8 = pkt(&cap, 8);
    assert_eq!(
        f8.info,
        "ERR 1064 You have an error in your SQL syntax"
    );
    assert!(!f8.expert.is_empty());
    assert!(cap.invariants.ok);

    let cap2 = mysql_conn().capture();
    assert_deterministic(&cap, &cap2);
}

// ---------------------------------------------------------------------------
// End-to-end: Redis
// ---------------------------------------------------------------------------

fn redis_conn() -> Conn {
    let mut c = Conn::new(41004, 6379);
    c.c2s(&resp_array(&["SET", "user:1", "alice"])); // frame 3
    c.s2c(b"+OK\r\n"); // frame 4
    c.c2s(&resp_array(&["GET", "user:1"])); // frame 5
    c.s2c(b"$5\r\nalice\r\n"); // frame 6
    let sel = resp_array(&["SELECT", "3"]);
    let split = 6;
    c.c2s(&sel[..split]); // frame 7 (incomplete)
    c.c2s(&sel[split..]); // frame 8 (completing)
    let err = b"-WRONGTYPE Operation against a key holding the wrong kind of value\r\n";
    c.s2c(&err[..20]); // frame 9 (incomplete error)
    c.s2c(&err[20..]); // frame 10 (completing error)
    c
}

#[test]
fn redis_end_to_end_capture() {
    let cap = redis_conn().capture();

    let f3 = pkt(&cap, 3);
    assert!(f3.has_protocol("redis"));
    assert_eq!(f3.top_protocol, "redis");
    assert_eq!(str_field(f3, "redis.command"), "SET");
    assert_eq!(str_field(f3, "redis.args"), "user:1 alice");
    assert_eq!(f3.info, "SET user:1 alice");

    // +OK reply: no redis layer.
    let f4 = pkt(&cap, 4);
    assert!(!f4.has_protocol("redis"));

    let f5 = pkt(&cap, 5);
    assert_eq!(str_field(f5, "redis.command"), "GET");
    assert_eq!(str_field(f5, "redis.args"), "user:1");

    // Bulk reply: no redis layer.
    let f6 = pkt(&cap, 6);
    assert!(!f6.has_protocol("redis"));

    // Incomplete SELECT in frame 7, completing on frame 8.
    assert!(!pkt(&cap, 7).has_protocol("redis"));
    let f8 = pkt(&cap, 8);
    assert_eq!(str_field(f8, "redis.command"), "SELECT");
    assert_eq!(u64_field(f8, "redis.db"), 3);

    // Error reply split across frames 9/10 completes on frame 10.
    assert!(!pkt(&cap, 9).has_protocol("redis"));
    let f10 = pkt(&cap, 10);
    assert_eq!(
        str_field(f10, "redis.error"),
        "WRONGTYPE Operation against a key holding the wrong kind of value"
    );
    assert!(f10.has_protocol("redis"));
    assert!(cap.invariants.ok);

    let cap2 = redis_conn().capture();
    assert_deterministic(&cap, &cap2);
}
