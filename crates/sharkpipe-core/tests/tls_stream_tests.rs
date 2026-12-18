//! Stream-level TLS record/handshake dissection and TLS 1.2/1.3 decryption tests.

use sharkpipe_core::bytes::{hex, internet_checksum};
use sharkpipe_core::capture::{Capture, CaptureOptions};
use sharkpipe_core::dissect::tls;
use sharkpipe_core::stream::ByteStream;
use sharkpipe_core::types::{FieldValue, Packet, RawFrame, Severity};
use sharkpipe_tlsdecrypt::{AeadAlg, HashAlg, KeyLog};

const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];
const CLIENT_PORT: u16 = 50000;
const SERVER_PORT: u16 = 443;
const PSH_ACK: u8 = 0x08 | 0x10;

const HTTP_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
const HTTP_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

// ---------------------------------------------------------------------------
// Raw frame builders (eth / ipv4 / tcp)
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
    let mut seg = Vec::new();
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack_num.to_be_bytes());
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
    let mut v = vec![0u8; 20];
    v[0] = 0x45;
    let total = (20 + payload.len()) as u16;
    v[2..4].copy_from_slice(&total.to_be_bytes());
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

/// Build a capture from ordered TCP payload segments: `(is_c2s, payload)`.
fn build_capture(segs: &[(bool, Vec<u8>)], keylog: Option<String>) -> Capture {
    let mut c_seq: u32 = 1000;
    let mut s_seq: u32 = 5000;
    let mut raws = Vec::new();
    for (i, (is_c2s, payload)) in segs.iter().enumerate() {
        let (src, dst, sport, dport, seq) = if *is_c2s {
            let s = c_seq;
            c_seq = c_seq.wrapping_add(payload.len() as u32);
            (CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, s)
        } else {
            let s = s_seq;
            s_seq = s_seq.wrapping_add(payload.len() as u32);
            (SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, s)
        };
        let seg = tcp_v4(src, dst, sport, dport, seq, 0, PSH_ACK, payload);
        let frame = eth(0x0800, &ipv4(src, dst, 6, &seg));
        raws.push(raw(i as u32 + 1, frame));
    }
    Capture::from_raw_with_options(
        "tls-test".into(),
        raws,
        &CaptureOptions {
            keylog,
            ..Default::default()
        },
    )
}

fn streams_from(segs: &[(bool, Vec<u8>)]) -> (ByteStream, ByteStream) {
    let mut c2s = ByteStream::new();
    let mut s2c = ByteStream::new();
    for (i, (is_c2s, payload)) in segs.iter().enumerate() {
        if *is_c2s {
            c2s.push(i as u32 + 1, payload);
        } else {
            s2c.push(i as u32 + 1, payload);
        }
    }
    (c2s, s2c)
}

// ---------------------------------------------------------------------------
// TLS / handshake building blocks
// ---------------------------------------------------------------------------

fn record(ctype: u8, version: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![ctype, (version >> 8) as u8, version as u8];
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn hs_msg(htype: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![
        htype,
        ((body.len() >> 16) & 0xff) as u8,
        ((body.len() >> 8) & 0xff) as u8,
        (body.len() & 0xff) as u8,
    ];
    v.extend_from_slice(body);
    v
}

fn add_ext(out: &mut Vec<u8>, etype: u16, data: &[u8]) {
    out.extend_from_slice(&etype.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn alpn_ext_data(alpn: &[&str]) -> Vec<u8> {
    let mut list = Vec::new();
    for p in alpn {
        list.push(p.len() as u8);
        list.extend_from_slice(p.as_bytes());
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(list.len() as u16).to_be_bytes());
    out.extend_from_slice(&list);
    out
}

fn sni_ext_data(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut out = Vec::new();
    out.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    out.push(0);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out
}

fn client_hello_body(
    random: &[u8; 32],
    sni: &str,
    alpn: &[&str],
    ciphers: &[u16],
    versions: &[u16],
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x0303u16.to_be_bytes());
    b.extend_from_slice(random);
    b.push(0); // session id
    b.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        b.extend_from_slice(&c.to_be_bytes());
    }
    b.push(1);
    b.push(0); // compression: null
    let mut exts = Vec::new();
    add_ext(&mut exts, 0x0000, &sni_ext_data(sni));
    add_ext(&mut exts, 0x0010, &alpn_ext_data(alpn));
    if !versions.is_empty() {
        let mut sv = vec![(versions.len() * 2) as u8];
        for v in versions {
            sv.extend_from_slice(&v.to_be_bytes());
        }
        add_ext(&mut exts, 0x002b, &sv);
    }
    b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    b.extend_from_slice(&exts);
    b
}

fn server_hello_body(
    random: &[u8; 32],
    suite: u16,
    version_ext: Option<u16>,
    alpn: Option<&str>,
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x0303u16.to_be_bytes());
    b.extend_from_slice(random);
    b.push(0); // session id
    b.extend_from_slice(&suite.to_be_bytes());
    b.push(0); // compression
    let mut exts = Vec::new();
    if let Some(v) = version_ext {
        add_ext(&mut exts, 0x002b, &v.to_be_bytes());
    }
    if let Some(a) = alpn {
        add_ext(&mut exts, 0x0010, &alpn_ext_data(&[a]));
    }
    b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    b.extend_from_slice(&exts);
    b
}

fn encrypted_extensions_body(alpn: Option<&str>) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(a) = alpn {
        add_ext(&mut exts, 0x0010, &alpn_ext_data(&[a]));
    }
    let mut body = Vec::new();
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    body
}

fn t13_spec(suite: u16) -> (HashAlg, AeadAlg) {
    match suite {
        0x1301 => (HashAlg::Sha256, AeadAlg::Aes128Gcm),
        0x1302 => (HashAlg::Sha384, AeadAlg::Aes256Gcm),
        0x1303 => (HashAlg::Sha256, AeadAlg::ChaCha20Poly1305),
        other => panic!("unsupported TLS 1.3 suite 0x{:04x}", other),
    }
}

fn tls13_record(suite: u16, secret: &[u8], seq: u64, inner_type: u8, data: &[u8]) -> Vec<u8> {
    let (hash, alg) = t13_spec(suite);
    let (key, mut nonce) = sharkpipe_tlsdecrypt::tls13_key_iv(hash, secret, alg.key_len());
    let seq_be = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_be[i];
    }
    let mut pt = data.to_vec();
    pt.push(inner_type);
    let len = pt.len() + 16;
    let aad = [23u8, 0x03, 0x03, (len >> 8) as u8, len as u8];
    let ct = alg.seal(&key, &nonce, &aad, &pt);
    let mut rec = vec![23u8, 0x03, 0x03, (ct.len() >> 8) as u8, ct.len() as u8];
    rec.extend_from_slice(&ct);
    rec
}

fn t12_spec(suite: u16) -> (HashAlg, AeadAlg) {
    match suite {
        0x009C | 0xC02B | 0xC02F => (HashAlg::Sha256, AeadAlg::Aes128Gcm),
        0x009D | 0xC02C | 0xC030 => (HashAlg::Sha384, AeadAlg::Aes256Gcm),
        0xCCA8 | 0xCCA9 => (HashAlg::Sha256, AeadAlg::ChaCha20Poly1305),
        other => panic!("unsupported TLS 1.2 suite 0x{:04x}", other),
    }
}

#[allow(clippy::too_many_arguments)]
fn tls12_gcm_record(
    suite: u16,
    is_client: bool,
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    seq: u64,
    explicit: [u8; 8],
    pt: &[u8],
) -> Vec<u8> {
    let (hash, alg) = t12_spec(suite);
    let (key, iv) = sharkpipe_tlsdecrypt::derive_tls12_key_iv(
        hash,
        alg,
        master_secret,
        client_random,
        server_random,
        is_client,
    );
    let (_, alg2) = t12_spec(suite);
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&iv[..4]);
    nonce[4..].copy_from_slice(&explicit);
    let mut aad = Vec::new();
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.push(23);
    aad.extend_from_slice(&0x0303u16.to_be_bytes());
    aad.extend_from_slice(&(pt.len() as u16).to_be_bytes());
    let ct = alg2.seal(&key, &nonce, &aad, pt);
    let mut payload = explicit.to_vec();
    payload.extend_from_slice(&ct);
    let mut rec = vec![23u8, 0x03, 0x03];
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(&payload);
    rec
}

fn keylog_line(label: &str, random: &[u8], secret: &[u8]) -> String {
    format!("{} {} {}\n", label, hex(random), hex(secret))
}

fn tls13_exchange() -> (Vec<(bool, Vec<u8>)>, String) {
    let cr = [0x11u8; 32];
    let sr = [0x22u8; 32];
    let c_hs = [0xa1u8; 32];
    let s_hs = [0xb2u8; 32];
    let c_app = [0xc3u8; 32];
    let s_app = [0xd4u8; 32];

    let ch = record(
        22,
        0x0301,
        &hs_msg(
            1,
            &client_hello_body(
                &cr,
                "example.com",
                &["http/1.1"],
                &[0x1301, 0x1302],
                &[0x0304, 0x0303],
            ),
        ),
    );
    let sh = record(
        22,
        0x0303,
        &hs_msg(
            2,
            &server_hello_body(&sr, 0x1301, Some(0x0304), None),
        ),
    );

    let mut srv_inner = Vec::new();
    srv_inner.extend_from_slice(&hs_msg(8, &encrypted_extensions_body(Some("http/1.1"))));
    srv_inner.extend_from_slice(&hs_msg(11, &[0, 0, 0]));
    srv_inner.extend_from_slice(&hs_msg(20, &[0xaa; 32]));
    let srv_enc = tls13_record(0x1301, &s_hs, 0, 22, &srv_inner);
    let cli_enc = tls13_record(0x1301, &c_hs, 0, 22, &hs_msg(20, &[0xbb; 32]));
    let c_req = tls13_record(0x1301, &c_app, 0, 23, HTTP_REQUEST);
    let s_resp = tls13_record(0x1301, &s_app, 0, 23, HTTP_RESPONSE);

    let mut keylog = String::new();
    keylog.push_str(&keylog_line("CLIENT_HANDSHAKE_TRAFFIC_SECRET", &cr, &c_hs));
    keylog.push_str(&keylog_line("SERVER_HANDSHAKE_TRAFFIC_SECRET", &cr, &s_hs));
    keylog.push_str(&keylog_line("CLIENT_TRAFFIC_SECRET_0", &cr, &c_app));
    keylog.push_str(&keylog_line("SERVER_TRAFFIC_SECRET_0", &cr, &s_app));

    let segs = vec![
        (true, ch[..20].to_vec()),
        (true, ch[20..].to_vec()),
        (false, sh),
        (false, srv_enc[..30].to_vec()),
        (false, srv_enc[30..].to_vec()),
        (true, cli_enc),
        (true, c_req),
        (false, s_resp),
    ];
    (segs, keylog)
}

// ---------------------------------------------------------------------------
// Field helpers
// ---------------------------------------------------------------------------

fn u64_fields(p: &Packet, name: &str) -> Vec<u64> {
    p.fields(name)
        .map(|f| match &f.value {
            FieldValue::U64(v) => *v,
            other => panic!("field {} is not U64: {:?}", name, other),
        })
        .collect()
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

fn str_fields(p: &Packet, name: &str) -> Vec<String> {
    p.fields(name)
        .map(|f| match &f.value {
            FieldValue::Str(s) => s.clone(),
            other => panic!("field {} is not Str: {:?}", name, other),
        })
        .collect()
}

fn any_decrypted(cap: &Capture) -> bool {
    cap.frames
        .iter()
        .any(|p| p.fields("tls.decrypted").any(|f| f.value == FieldValue::Bool(true)))
}

fn has_expert(p: &Packet, needle: &str, sev: Severity) -> bool {
    p.expert
        .iter()
        .any(|e| e.message.contains(needle) && e.severity == sev)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn tls13_handshake_and_decryption() {
    let (segs, keylog) = tls13_exchange();
    let cap = build_capture(&segs, Some(keylog.clone()));
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);

    // Frame 1: partial ClientHello record -> no tls layer yet.
    assert!(!cap.frame(1).unwrap().has_protocol("tls"));

    // Frame 2: ClientHello completes (record + handshake fields).
    let f2 = cap.frame(2).unwrap();
    assert!(f2.has_protocol("tls"));
    assert_eq!(u64_field(f2, "tls.record.content_type"), 22);
    assert_eq!(f2.display("tls.record.version"), Some("0x0301"));
    assert_eq!(u64_field(f2, "tls.handshake.type"), 1);
    assert_eq!(f2.display("tls.handshake.version"), Some("0x0303"));
    assert_eq!(f2.display("tls.handshake.random"), Some(hex(&[0x11u8; 32]).as_str()));
    assert_eq!(
        f2.display("tls.handshake.extensions_server_name"),
        Some("example.com")
    );
    assert_eq!(f2.display("tls.handshake.alpn.protocols"), Some("http/1.1"));
    assert_eq!(
        f2.display("tls.handshake.supported_versions"),
        Some("0x0304,0x0303")
    );
    let suites = str_fields(f2, "tls.handshake.ciphersuite");
    assert_eq!(suites, vec!["0x1301".to_string(), "0x1302".to_string()]);
    let ja3 = f2.display("tls.handshake.ja3").expect("ja3").to_string();
    assert_eq!(ja3.len(), 32);
    assert!(ja3.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    // Frame 3: ServerHello.
    let f3 = cap.frame(3).unwrap();
    assert_eq!(u64_field(f3, "tls.handshake.type"), 2);
    assert_eq!(f3.display("tls.handshake.version"), Some("0x0304"));
    assert_eq!(f3.display("tls.handshake.random"), Some(hex(&[0x22u8; 32]).as_str()));
    assert_eq!(str_fields(f3, "tls.handshake.ciphersuite"), vec!["0x1301".to_string()]);

    // Frame 5: server encrypted handshake record completes (split across frames 4-5).
    let f5 = cap.frame(5).unwrap();
    assert_eq!(u64_field(f5, "tls.record.content_type"), 23);
    assert!(bool_field(f5, "tls.decrypted"));
    let hs_types = u64_fields(f5, "tls.handshake.type");
    assert!(hs_types.contains(&8), "EncryptedExtensions expected: {:?}", hs_types);
    assert!(hs_types.contains(&11), "Certificate expected: {:?}", hs_types);
    assert!(hs_types.contains(&20), "Finished expected: {:?}", hs_types);
    assert_eq!(
        f5.display("tls.handshake.alpn.protocols"),
        Some("http/1.1")
    );

    // Frame 6: client Finished (encrypted handshake epoch).
    let f6 = cap.frame(6).unwrap();
    assert!(bool_field(f6, "tls.decrypted"));
    assert!(u64_fields(f6, "tls.handshake.type").contains(&20));
    assert!(!f6.fields("tls.app_data.len").any(|_| true));

    // Frame 7/8: decrypted application data.
    let f7 = cap.frame(7).unwrap();
    assert!(bool_field(f7, "tls.decrypted"));
    assert_eq!(u64_field(f7, "tls.app_data.len"), HTTP_REQUEST.len() as u64);

    let f8 = cap.frame(8).unwrap();
    assert!(bool_field(f8, "tls.decrypted"));
    assert_eq!(u64_field(f8, "tls.app_data.len"), HTTP_RESPONSE.len() as u64);

    // Inner HTTP/1 dispatch over the decrypted plaintext stream.
    assert!(f7.has_protocol("http"), "protocols: {:?}", f7.layers.iter().map(|l| &l.protocol).collect::<Vec<_>>());
    assert_eq!(f7.display("http.request.method"), Some("GET"));
    assert_eq!(f7.display("http.request.uri"), Some("/"));
    assert!(f8.has_protocol("http"));
    assert_eq!(u64_field(f8, "http.response.code"), 200);

    // Direct tls::dissect_stream: decrypted plaintext and ALPN.
    let (c2s, s2c) = streams_from(&segs);
    let kl = KeyLog::parse(&keylog);
    let outcome = tls::dissect_stream(&c2s, &s2c, Some(&kl), 0);
    assert_eq!(outcome.alpn.as_deref(), Some("http/1.1"));
    let (pc2s, ps2c) = outcome.plaintext.expect("plaintext streams");
    assert_eq!(pc2s.bytes, HTTP_REQUEST);
    assert_eq!(ps2c.bytes, HTTP_RESPONSE);
}

#[test]
fn tls12_gcm_decryption() {
    let cr = [0x33u8; 32];
    let sr = [0x44u8; 32];
    let ms = [0x55u8; 48];
    let suite = 0xC02Fu16;

    let ch = record(
        22,
        0x0303,
        &hs_msg(
            1,
            &client_hello_body(
                &cr,
                "example.com",
                &["http/1.1"],
                &[0xC02F],
                &[0x0303],
            ),
        ),
    );
    let sh = record(
        22,
        0x0303,
        &hs_msg(2, &server_hello_body(&sr, suite, None, None)),
    );
    let ccs_c = record(20, 0x0303, &[1]);
    let ccs_s = record(20, 0x0303, &[1]);
    let s_app = tls12_gcm_record(suite, false, &ms, &cr, &sr, 0, [0, 0, 0, 0, 0, 0, 0, 1], HTTP_RESPONSE);
    let c_app = tls12_gcm_record(suite, true, &ms, &cr, &sr, 0, [0, 0, 0, 0, 0, 0, 0, 2], HTTP_REQUEST);

    let keylog = keylog_line("CLIENT_RANDOM", &cr, &ms);
    let segs = vec![
        (true, ch),
        (false, sh),
        (true, ccs_c),
        (false, ccs_s),
        (false, s_app),
        (true, c_app),
    ];
    let cap = build_capture(&segs, Some(keylog.clone()));
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);

    let f2 = cap.frame(2).unwrap();
    assert_eq!(u64_field(f2, "tls.handshake.type"), 2);
    assert_eq!(f2.display("tls.handshake.version"), Some("0x0303"));
    assert_eq!(str_fields(f2, "tls.handshake.ciphersuite"), vec!["0xc02f".to_string()]);

    let f5 = cap.frame(5).unwrap();
    assert!(bool_field(f5, "tls.decrypted"));
    assert_eq!(u64_field(f5, "tls.app_data.len"), HTTP_RESPONSE.len() as u64);

    let f6 = cap.frame(6).unwrap();
    assert!(bool_field(f6, "tls.decrypted"));
    assert_eq!(u64_field(f6, "tls.app_data.len"), HTTP_REQUEST.len() as u64);

    let (c2s, s2c) = streams_from(&segs);
    let kl = KeyLog::parse(&keylog);
    let outcome = tls::dissect_stream(&c2s, &s2c, Some(&kl), 0);
    let (pc2s, ps2c) = outcome.plaintext.expect("plaintext streams");
    assert_eq!(pc2s.bytes, HTTP_REQUEST);
    assert_eq!(ps2c.bytes, HTTP_RESPONSE);
}

#[test]
fn tls13_without_keylog_does_not_decrypt() {
    let (segs, _keylog) = tls13_exchange();
    let cap = build_capture(&segs, None);
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);
    assert!(!any_decrypted(&cap));

    let f2 = cap.frame(2).unwrap();
    assert_eq!(u64_field(f2, "tls.handshake.type"), 1);
    assert_eq!(
        f2.display("tls.handshake.extensions_server_name"),
        Some("example.com")
    );
    let f3 = cap.frame(3).unwrap();
    assert_eq!(u64_field(f3, "tls.handshake.type"), 2);
    assert_eq!(str_fields(f3, "tls.handshake.ciphersuite"), vec!["0x1301".to_string()]);

    let (c2s, s2c) = streams_from(&segs);
    let outcome = tls::dissect_stream(&c2s, &s2c, None, 0);
    assert!(outcome.plaintext.is_none());
}

#[test]
fn tls13_keylog_missing_client_random_does_not_decrypt() {
    let (segs, _) = tls13_exchange();
    let other = [0x99u8; 32];
    let mut keylog = String::new();
    keylog.push_str(&keylog_line("CLIENT_HANDSHAKE_TRAFFIC_SECRET", &other, &[0xa1u8; 32]));
    keylog.push_str(&keylog_line("SERVER_HANDSHAKE_TRAFFIC_SECRET", &other, &[0xb2u8; 32]));
    keylog.push_str(&keylog_line("CLIENT_TRAFFIC_SECRET_0", &other, &[0xc3u8; 32]));
    keylog.push_str(&keylog_line("SERVER_TRAFFIC_SECRET_0", &other, &[0xd4u8; 32]));

    let cap = build_capture(&segs, Some(keylog));
    assert!(cap.invariants.ok);
    assert!(!any_decrypted(&cap));
}

#[test]
fn unsupported_cipher_suite_emits_note() {
    let cr = [0x66u8; 32];
    let sr = [0x77u8; 32];
    let ms = [0x88u8; 48];
    // TLS_DHE_RSA_WITH_AES_256_CBC_SHA — DHE key exchange is not implemented
    // (CBC suites such as 0xC013 are supported since M16).
    let suite = 0x0039u16;

    let ch = record(
        22,
        0x0303,
        &hs_msg(
            1,
            &client_hello_body(&cr, "example.com", &["http/1.1"], &[suite], &[0x0303]),
        ),
    );
    let sh = record(
        22,
        0x0303,
        &hs_msg(2, &server_hello_body(&sr, suite, None, None)),
    );
    let ccs_c = record(20, 0x0303, &[1]);
    let ccs_s = record(20, 0x0303, &[1]);
    let app = record(23, 0x0303, &[0u8; 40]);

    let keylog = keylog_line("CLIENT_RANDOM", &cr, &ms);
    let segs = vec![(true, ch), (false, sh), (true, ccs_c), (false, ccs_s), (false, app)];
    let cap = build_capture(&segs, Some(keylog));
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);

    let f2 = cap.frame(2).unwrap();
    assert!(
        has_expert(f2, "not supported", Severity::Note),
        "expected unsupported-suite Note expert, got {:?}",
        f2.expert
    );
    assert!(
        f2.expert
            .iter()
            .any(|e| e.message.contains("TLS cipher suite 0x0039 not supported for decryption")),
    );
    assert!(!any_decrypted(&cap));
}
