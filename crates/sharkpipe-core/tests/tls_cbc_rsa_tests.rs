//! M16: TLS 1.2 CBC decryption, RSA key exchange (private key), X.509 certificate
//! parsing and cert_* field emission.

use sharkpipe_core::bytes::{hex, internet_checksum};
use sharkpipe_core::capture::{Capture, CaptureOptions};
use sharkpipe_core::dissect::{tls, x509};
use sharkpipe_core::stream::{ByteStream, StreamEvent};
use sharkpipe_core::types::{FieldValue, Packet, RawFrame, Severity};
use sharkpipe_tlsdecrypt::cbc::tls_cbc_encrypt;
use sharkpipe_tlsdecrypt::rsa::RsaPrivateKey;
use sharkpipe_tlsdecrypt::{
    derive_tls12_cbc_keys, tls12_prf, tls13_key_iv, AeadAlg, HashAlg, KeyLog, MacAlg,
};

const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];
const CLIENT_PORT: u16 = 50000;
const SERVER_PORT: u16 = 443;
const PSH_ACK: u8 = 0x08 | 0x10;

const HTTP_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
const HTTP_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

// Hardcoded throwaway 1024-bit TEST key (generated with `openssl genrsa 1024`).
// Public test fixture only — never used for anything real.
const TEST_KEY_PKCS1: &str = "
-----BEGIN RSA PRIVATE KEY-----
MIICXQIBAAKBgQCZ8ksUGj3UJbePO6fx/1TX4hNv/VKL/ep0AgH99+dFUpCeCE62
3Mn0JQ4vbjTAXQ5QyWKkyg5pQzQXd79nVyW0sDStpIyZeMRLEtqDRL4eUYhI+EqK
85TfM7buFOMYj/ZNb0wNXAZA4xUNXCZB2ln7dctQqHEicJPkbHi3mDIPHQIDAQAB
AoGAXaGUMGHVgRZ/kkpCV1lojPUfxVlZv3NsCaq+82y36N3Sv4tl9KpM2oU/H3Hz
+5udfV0+9eM+6J7LLArVC1FhyJZvz3TyQlvPV9r/nYeqNYFIHhPLATZw9FcEoRDW
3q/F+qwz4DS74mI9wCqf+tMBRfbPjPiC6qSYj5zFK+HWNIECQQDJhIvimuti7bPM
g5N8h4aKLxpjFoYkueQ2snSjpPgJW0QG1fELY7qdNORYS4w/ghvbiCSjJimA5r5G
+GNEufP1AkEAw5E9jJnMngkFufKWpIgZdvRGrjfdpbZAbalaCjNq2v4h+rKblDLh
vbfc60s4z00q2QnvrLb6bev1oqhTDETdiQJAZu/7GLz0AmvTzWNkwlbkRc/71aPa
0AXY6ovMAw+w1+6z2B4O7Dd8SvOKtQOaV5KZslFgDarfxoWXqt8UrjWixQJBAIS9
mXxMjCEcWKGs8ej9Y+NkzHDGBJDM0pBcaXwRCE9aPTAPeSAvJSADo1SluwqiAxpL
7z1Y+UQQ66oa/DuQppkCQQCsjxpBM3RcWzUayRlt6Gx8J4W23PRrGLdi1j1vtAOV
xGhnlBbbhtsbeQUQLEx/pegRPlJYpCyH7PYcA7EFIx6q
-----END RSA PRIVATE KEY-----
";

// ---------------------------------------------------------------------------
// Raw frame builders (eth / ipv4 / tcp) — same patterns as tls_stream_tests.rs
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

struct Opts<'a> {
    keylog: Option<&'a str>,
    key: Option<&'a str>,
}

fn build_capture(segs: &[(bool, Vec<u8>)], opts: Opts) -> Capture {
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
        "tls-m16-test".into(),
        raws,
        &CaptureOptions {
            keylog: opts.keylog.map(|s| s.to_string()),
            key: opts.key.map(|s| s.to_string()),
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
    b.push(0);
    b.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        b.extend_from_slice(&c.to_be_bytes());
    }
    b.push(1);
    b.push(0);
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

fn server_hello_body(random: &[u8; 32], suite: u16, alpn: Option<&str>) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x0303u16.to_be_bytes());
    b.extend_from_slice(random);
    b.push(0);
    b.extend_from_slice(&suite.to_be_bytes());
    b.push(0);
    let mut exts = Vec::new();
    if let Some(a) = alpn {
        add_ext(&mut exts, 0x0010, &alpn_ext_data(&[a]));
    }
    b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    b.extend_from_slice(&exts);
    b
}

fn keylog_line(label: &str, random: &[u8], secret: &[u8]) -> String {
    format!("{} {} {}\n", label, hex(random), hex(secret))
}

/// Build an encrypted TLS 1.2 CBC record.
#[allow(clippy::too_many_arguments)]
fn tls12_cbc_record(
    prf: HashAlg,
    key_len: usize,
    mac: MacAlg,
    is_client: bool,
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    seq: u64,
    ctype: u8,
    iv: [u8; 16],
    pt: &[u8],
) -> Vec<u8> {
    let (mac_key, key) = derive_tls12_cbc_keys(
        prf,
        key_len,
        mac.len(),
        master_secret,
        client_random,
        server_random,
        is_client,
    );
    let frag = tls_cbc_encrypt(mac, &mac_key, &key, seq, ctype, 0x0303, pt, &iv).expect("encrypt");
    record(ctype, 0x0303, &frag)
}

// ---------------------------------------------------------------------------
// Field helpers
// ---------------------------------------------------------------------------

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

fn has_expert(p: &Packet, needle: &str, sev: Severity) -> bool {
    p.expert
        .iter()
        .any(|e| e.message.contains(needle) && e.severity == sev)
}

fn any_decrypted(cap: &Capture) -> bool {
    cap.frames
        .iter()
        .any(|p| p.fields("tls.decrypted").any(|f| f.value == FieldValue::Bool(true)))
}

fn ev_field<'a>(events: &'a [StreamEvent], frame: u32, name: &str) -> Option<&'a FieldValue> {
    events
        .iter()
        .filter(|e| e.frame == frame)
        .flat_map(|e| e.layer.fields.iter())
        .find(|f| f.name == name)
        .map(|f| &f.value)
}

// ---------------------------------------------------------------------------
// Handcrafted DER certificate builder (tests x509 parsing)
// ---------------------------------------------------------------------------

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    if body.len() < 128 {
        v.push(body.len() as u8);
    } else {
        let mut lenb = Vec::new();
        let mut l = body.len();
        while l > 0 {
            lenb.push((l & 0xff) as u8);
            l >>= 8;
        }
        lenb.reverse();
        v.push(0x80 | lenb.len() as u8);
        v.extend_from_slice(&lenb);
    }
    v.extend_from_slice(body);
    v
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Vec::new();
    for i in items {
        b.extend_from_slice(i);
    }
    tlv(0x30, &b)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Vec::new();
    for i in items {
        b.extend_from_slice(i);
    }
    tlv(0x31, &b)
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    tlv(0x06, bytes)
}

fn der_int(bytes_be: &[u8]) -> Vec<u8> {
    tlv(0x02, bytes_be)
}

fn der_utf8(s: &str) -> Vec<u8> {
    tlv(0x0c, s.as_bytes())
}

fn der_printable(s: &str) -> Vec<u8> {
    tlv(0x13, s.as_bytes())
}

fn der_bitstring(data: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8];
    b.extend_from_slice(data);
    tlv(0x03, &b)
}

fn der_octet(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

fn der_null() -> Vec<u8> {
    tlv(0x05, &[])
}

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_C: &[u8] = &[0x55, 0x04, 0x06];
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

fn rdn(oid: &[u8], value: Vec<u8>) -> Vec<u8> {
    der_set(&[der_seq(&[der_oid(oid), value])])
}

fn test_cert_der(not_before: Vec<u8>, not_after: Vec<u8>) -> Vec<u8> {
    let alg = der_seq(&[der_oid(OID_SHA256_RSA), der_null()]);
    let issuer = der_seq(&[rdn(OID_CN, der_utf8("Test CA"))]);
    let subject = der_seq(&[
        rdn(OID_C, der_printable("US")),
        rdn(OID_O, der_utf8("Example Org")),
        rdn(OID_CN, der_utf8("example.com")),
    ]);
    let validity = der_seq(&[not_before, not_after]);
    let spki = der_seq(&[
        der_seq(&[der_oid(OID_RSA), der_null()]),
        der_bitstring(&[0x30, 0x00]),
    ]);
    let san_names = der_seq(&[tlv(0x82, b"example.com"), tlv(0x82, b"www.example.com")]);
    let ext_san = der_seq(&[der_oid(OID_SAN), der_octet(&san_names)]);
    let exts = tlv(0xa3, &der_seq(&[ext_san]));
    let version = tlv(0xa0, &der_int(&[2]));
    let tbs = der_seq(&[
        version,
        der_int(&[0x01]),
        alg.clone(),
        issuer,
        validity,
        subject,
        spki,
        exts,
    ]);
    der_seq(&[tbs, alg, der_bitstring(&[0x00, 0x01])])
}

fn tls_cert_message_body(der: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    let n = der.len();
    inner.push((n >> 16) as u8);
    inner.push((n >> 8) as u8);
    inner.push(n as u8);
    inner.extend_from_slice(der);
    let mut body = Vec::new();
    let total = inner.len();
    body.push((total >> 16) as u8);
    body.push((total >> 8) as u8);
    body.push(total as u8);
    body.extend_from_slice(&inner);
    body
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn tls12_cbc_handshake_decrypts_http() {
    // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
    let prf = HashAlg::Sha256;
    let key_len = 16usize;
    let mac = MacAlg::Sha256;
    let suite = 0xC027u16;

    let cr = [0x33u8; 32];
    let sr = [0x44u8; 32];
    let ms = [0x55u8; 48];

    let ch = record(
        22,
        0x0303,
        &hs_msg(
            1,
            &client_hello_body(
                &cr,
                "example.com",
                &["http/1.1"],
                &[0xC027, 0xC013, 0x002F],
                &[0x0303, 0x0302],
            ),
        ),
    );
    let sh = record(22, 0x0303, &hs_msg(2, &server_hello_body(&sr, suite, None)));
    let ccs_c = record(20, 0x0303, &[1]);
    let ccs_s = record(20, 0x0303, &[1]);

    let s_fin = tls12_cbc_record(
        prf, key_len, mac, false, &ms, &cr, &sr, 0, 22, [0x01; 16], &hs_msg(20, &[0xaa; 12]),
    );
    let c_fin = tls12_cbc_record(
        prf, key_len, mac, true, &ms, &cr, &sr, 0, 22, [0x02; 16], &hs_msg(20, &[0xbb; 12]),
    );
    let c_app = tls12_cbc_record(
        prf, key_len, mac, true, &ms, &cr, &sr, 1, 23, [0x03; 16], HTTP_REQUEST,
    );
    let s_app = tls12_cbc_record(
        prf, key_len, mac, false, &ms, &cr, &sr, 1, 23, [0x04; 16], HTTP_RESPONSE,
    );

    let keylog = keylog_line("CLIENT_RANDOM", &cr, &ms);
    let segs = vec![
        (true, ch),
        (false, sh),
        (true, ccs_c),
        (false, ccs_s),
        (false, s_fin),
        (true, c_fin),
        (true, c_app),
        (false, s_app),
    ];
    let cap = build_capture(&segs, Opts { keylog: Some(&keylog), key: None });
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);

    // Frame 2: ServerHello selects the CBC suite.
    let f2 = cap.frame(2).unwrap();
    assert_eq!(u64_field(f2, "tls.handshake.type"), 2);
    assert_eq!(str_field(f2, "tls.handshake.ciphersuite"), "0xc027");
    assert!(!has_expert(f2, "not supported", Severity::Note));

    // Frame 5: server encrypted Finished (encrypted handshake record).
    let f5 = cap.frame(5).unwrap();
    assert!(bool_field(f5, "tls.decrypted"));
    assert!(f5
        .fields("tls.handshake.type")
        .any(|f| f.value == FieldValue::U64(20)));

    // Frame 6: client encrypted Finished.
    let f6 = cap.frame(6).unwrap();
    assert!(bool_field(f6, "tls.decrypted"));

    // Frame 7: decrypted HTTP GET over CBC.
    let f7 = cap.frame(7).unwrap();
    assert!(bool_field(f7, "tls.decrypted"));
    assert_eq!(u64_field(f7, "tls.app_data.len"), HTTP_REQUEST.len() as u64);
    assert!(
        f7.has_protocol("http"),
        "protocols: {:?}",
        f7.layers.iter().map(|l| &l.protocol).collect::<Vec<_>>()
    );
    assert_eq!(f7.display("http.request.method"), Some("GET"));
    assert_eq!(f7.display("http.request.uri"), Some("/"));
    assert_eq!(f7.display("http.host"), Some("example.com"));

    // Frame 8: decrypted HTTP response.
    let f8 = cap.frame(8).unwrap();
    assert!(bool_field(f8, "tls.decrypted"));
    assert_eq!(u64_field(f8, "tls.app_data.len"), HTTP_RESPONSE.len() as u64);
    assert!(f8.has_protocol("http"));
    assert_eq!(u64_field(f8, "http.response.code"), 200);

    // Direct tls::dissect_stream: plaintext streams.
    let (c2s, s2c) = streams_from(&segs);
    let kl = KeyLog::parse(&keylog);
    let outcome = tls::dissect_stream(&c2s, &s2c, Some(&kl), 0);
    assert_eq!(outcome.alpn.as_deref(), Some("http/1.1"));
    let (pc2s, ps2c) = outcome.plaintext.expect("plaintext streams");
    assert_eq!(pc2s.bytes, HTTP_REQUEST);
    assert_eq!(ps2c.bytes, HTTP_RESPONSE);
}

fn str_field(p: &Packet, name: &str) -> String {
    match p.field(name).unwrap_or_else(|| panic!("missing field {}", name)).value {
        FieldValue::Str(ref s) => s.clone(),
        ref other => panic!("field {} is not Str: {:?}", name, other),
    }
}

#[test]
fn tls12_cbc_sha1_mac_suite_decrypts() {
    // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA (HMAC-SHA1)
    let prf = HashAlg::Sha256;
    let key_len = 16usize;
    let mac = MacAlg::Sha1;
    let suite = 0xC013u16;
    let cr = [0x61u8; 32];
    let sr = [0x62u8; 32];
    let ms = [0x63u8; 48];

    let ch = record(
        22,
        0x0303,
        &hs_msg(1, &client_hello_body(&cr, "example.com", &["http/1.1"], &[suite], &[0x0303])),
    );
    let sh = record(22, 0x0303, &hs_msg(2, &server_hello_body(&sr, suite, None)));
    let ccs = record(20, 0x0303, &[1]);
    let c_app = tls12_cbc_record(prf, key_len, mac, true, &ms, &cr, &sr, 0, 23, [0x07; 16], HTTP_REQUEST);

    let keylog = keylog_line("CLIENT_RANDOM", &cr, &ms);
    let segs = vec![(true, ch), (false, sh), (true, ccs), (true, c_app)];
    let cap = build_capture(&segs, Opts { keylog: Some(&keylog), key: None });
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);
    let f4 = cap.frame(4).unwrap();
    assert!(bool_field(f4, "tls.decrypted"));
    assert_eq!(u64_field(f4, "tls.app_data.len"), HTTP_REQUEST.len() as u64);
    assert_eq!(f4.display("http.request.method"), Some("GET"));
}

#[test]
fn tls12_cbc_tampered_record_emits_warn_and_continues() {
    let prf = HashAlg::Sha256;
    let key_len = 16usize;
    let mac = MacAlg::Sha256;
    let suite = 0xC027u16;
    let cr = [0x71u8; 32];
    let sr = [0x72u8; 32];
    let ms = [0x73u8; 48];

    let ch = record(
        22,
        0x0303,
        &hs_msg(1, &client_hello_body(&cr, "example.com", &["http/1.1"], &[suite], &[0x0303])),
    );
    let sh = record(22, 0x0303, &hs_msg(2, &server_hello_body(&sr, suite, None)));
    let ccs = record(20, 0x0303, &[1]);
    let mut bad = tls12_cbc_record(prf, key_len, mac, true, &ms, &cr, &sr, 0, 23, [0x08; 16], HTTP_REQUEST);
    // Tamper with the last ciphertext byte.
    let last = bad.len() - 1;
    bad[last] ^= 0xff;
    // A plaintext (garbage) short record must not panic either.
    let short = record(23, 0x0303, &[0u8; 5]);

    let keylog = keylog_line("CLIENT_RANDOM", &cr, &ms);
    let segs = vec![
        (true, ch),
        (false, sh),
        (true, ccs),
        (true, bad),
        (true, short),
    ];
    let cap = build_capture(&segs, Opts { keylog: Some(&keylog), key: None });
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);
    assert!(!any_decrypted(&cap));
    let f4 = cap.frame(4).unwrap();
    assert!(has_expert(f4, "TLS record decryption failed", Severity::Warn));
}

#[test]
fn tls12_certificate_fields_from_plaintext_handshake() {
    let cr = [0x81u8; 32];
    let sr = [0x82u8; 32];
    let der = test_cert_der(
        tlv(0x17, b"260101000000Z"),
        tlv(0x17, b"360101000000Z"),
    );
    let suite = 0xC02Fu16;
    let ch = record(
        22,
        0x0303,
        &hs_msg(1, &client_hello_body(&cr, "example.com", &["http/1.1"], &[suite], &[0x0303])),
    );
    let sh = record(22, 0x0303, &hs_msg(2, &server_hello_body(&sr, suite, None)));
    let cert = record(22, 0x0303, &hs_msg(11, &tls_cert_message_body(&der)));
    let shd = record(22, 0x0303, &hs_msg(14, &[]));

    let segs = vec![(true, ch), (false, sh), (false, cert), (false, shd)];
    let cap = build_capture(&segs, Opts { keylog: None, key: None });
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);

    let f3 = cap.frame(3).unwrap();
    assert_eq!(u64_field(f3, "tls.handshake.type"), 11);
    assert_eq!(f3.display("tls.handshake.cert_subject"), Some("example.com"));
    assert_eq!(
        f3.display("tls.handshake.cert_san"),
        Some("example.com,www.example.com")
    );
    assert_eq!(f3.display("tls.handshake.cert_issuer"), Some("CN=Test CA"));
    assert_eq!(
        f3.display("tls.handshake.cert_not_before"),
        Some("2026-01-01T00:00:00Z")
    );
    assert_eq!(
        f3.display("tls.handshake.cert_not_after"),
        Some("2036-01-01T00:00:00Z")
    );

    // GeneralizedTime variant.
    let der2 = test_cert_der(
        tlv(0x18, b"20501231235959Z"),
        tlv(0x18, b"20511231235959Z"),
    );
    let info = x509::parse_certificate(&der2).expect("parse generalized time cert");
    assert_eq!(info.not_before, "2050-12-31T23:59:59Z");
    assert_eq!(info.not_after, "2051-12-31T23:59:59Z");
    assert_eq!(info.subject_cn.as_deref(), Some("example.com"));
    assert_eq!(info.subject, "C=US, O=Example Org, CN=example.com");
    assert_eq!(info.issuer, "CN=Test CA");
    assert_eq!(info.san, vec!["example.com".to_string(), "www.example.com".to_string()]);

    // Malformed input: no panic, returns None.
    assert!(x509::parse_certificate(&[]).is_none());
    assert!(x509::parse_certificate(&[0x30, 0x00]).is_none());
    assert!(x509::parse_certificate(b"garbage").is_none());
    assert!(x509::parse_certificate(&der[..der.len() / 2]).is_none());
    assert!(x509::first_certificate_from_tls_message(&[]).is_none());
    assert!(x509::first_certificate_from_tls_message(&[0, 0, 0]).is_none());
    assert!(x509::first_certificate_from_tls_message(&[0, 0, 0, 0, 0, 1, 0xff]).is_none());
}

#[test]
fn tls12_rsa_key_exchange_decrypts_with_private_key() {
    // TLS_RSA_WITH_AES_128_CBC_SHA (HMAC-SHA1 MAC)
    let prf = HashAlg::Sha256;
    let key_len = 16usize;
    let mac = MacAlg::Sha1;
    let suite = 0x002Fu16;

    let cr = [0x91u8; 32];
    let sr = [0x92u8; 32];
    let rsa = RsaPrivateKey::from_pem(TEST_KEY_PKCS1).expect("test RSA key");
    assert_eq!(rsa.modulus_len(), 128);

    // Premaster secret is NOT in the keylog: derived only via the RSA private key.
    let mut premaster = vec![0x03u8, 0x03];
    premaster.extend((0..46u8).map(|i| i.wrapping_mul(11).wrapping_add(1)));
    assert_eq!(premaster.len(), 48);
    let cke_body = rsa.encrypt_pkcs1_v15(&premaster).expect("encrypt premaster");

    // master_secret = PRF(premaster, "master secret", client_random || server_random)
    let mut seed = Vec::new();
    seed.extend_from_slice(&cr);
    seed.extend_from_slice(&sr);
    let ms = tls12_prf(prf, &premaster, b"master secret", &seed, 48);

    let ch = record(
        22,
        0x0303,
        &hs_msg(
            1,
            &client_hello_body(&cr, "example.com", &["http/1.1"], &[0x002F, 0x0035], &[0x0303]),
        ),
    );
    let sh = record(22, 0x0303, &hs_msg(2, &server_hello_body(&sr, suite, None)));
    let shd = record(22, 0x0303, &hs_msg(14, &[]));
    let cke = record(22, 0x0303, &hs_msg(16, &cke_body));
    let ccs_c = record(20, 0x0303, &[1]);
    let ccs_s = record(20, 0x0303, &[1]);
    let c_fin = tls12_cbc_record(
        prf, key_len, mac, true, &ms, &cr, &sr, 0, 22, [0x0a; 16], &hs_msg(20, &[0xbb; 12]),
    );
    let s_fin = tls12_cbc_record(
        prf, key_len, mac, false, &ms, &cr, &sr, 0, 22, [0x0b; 16], &hs_msg(20, &[0xaa; 12]),
    );
    let c_app = tls12_cbc_record(
        prf, key_len, mac, true, &ms, &cr, &sr, 1, 23, [0x0c; 16], HTTP_REQUEST,
    );
    let s_app = tls12_cbc_record(
        prf, key_len, mac, false, &ms, &cr, &sr, 1, 23, [0x0d; 16], HTTP_RESPONSE,
    );

    let segs = vec![
        (true, ch),
        (false, sh),
        (false, shd),
        (true, cke),
        (true, ccs_c),
        (false, ccs_s),
        (true, c_fin),
        (false, s_fin),
        (true, c_app),
        (false, s_app),
    ];

    // No keylog text at all — only the RSA private key.
    let kl = KeyLog::parse_with_key(None, Some(TEST_KEY_PKCS1));
    assert!(kl.rsa_key().is_some(), "RSA key attached");
    let (c2s, s2c) = streams_from(&segs);
    let outcome = tls::dissect_stream(&c2s, &s2c, Some(&kl), 0);
    let (pc2s, ps2c) = outcome.plaintext.expect("plaintext from RSA kx");
    assert_eq!(pc2s.bytes, HTTP_REQUEST);
    assert_eq!(ps2c.bytes, HTTP_RESPONSE);

    // Decrypted flags emitted on the app-data frames (frames 9/10).
    assert_eq!(
        ev_field(&outcome.events, 9, "tls.decrypted"),
        Some(&FieldValue::Bool(true))
    );
    assert_eq!(
        ev_field(&outcome.events, 9, "tls.app_data.len"),
        Some(&FieldValue::U64(HTTP_REQUEST.len() as u64))
    );
    assert_eq!(
        ev_field(&outcome.events, 10, "tls.decrypted"),
        Some(&FieldValue::Bool(true))
    );
    assert_eq!(
        ev_field(&outcome.events, 10, "tls.app_data.len"),
        Some(&FieldValue::U64(HTTP_RESPONSE.len() as u64))
    );

    // 2-byte length-prefixed ClientKeyExchange body variant is accepted too.
    let mut prefixed = Vec::new();
    prefixed.extend_from_slice(&(cke_body.len() as u16).to_be_bytes());
    prefixed.extend_from_slice(&cke_body);
    let mut segs2 = segs.clone();
    segs2[3] = (true, record(22, 0x0303, &hs_msg(16, &prefixed)));
    let (c2s2, s2c2) = streams_from(&segs2);
    let outcome2 = tls::dissect_stream(&c2s2, &s2c2, Some(&kl), 0);
    let (pc2s2, ps2c2) = outcome2.plaintext.expect("plaintext with length-prefixed CKE");
    assert_eq!(pc2s2.bytes, HTTP_REQUEST);
    assert_eq!(ps2c2.bytes, HTTP_RESPONSE);

    // Without the RSA key (and without a keylog master secret): Note, no decryption.
    let kl_empty = KeyLog::parse("");
    let outcome3 = tls::dissect_stream(&c2s, &s2c, Some(&kl_empty), 0);
    assert!(outcome3.plaintext.is_none());
    let has_note = outcome3.events.iter().any(|e| {
        e.layer
            .expert
            .iter()
            .any(|x| x.message.contains("RSA key exchange requires server private key"))
    });
    assert!(has_note, "expected RSA-key-missing Note, events: {:?}", outcome3.events.iter().flat_map(|e| e.layer.expert.iter().map(|x| &x.message)).collect::<Vec<_>>());
}

#[test]
fn tls12_rsa_key_exchange_via_capture_options_key() {
    // End-to-end through CaptureOptions { key: Some(pem) } (no keylog).
    // Requires capture.rs to build the KeyLog via
    // `KeyLog::parse_with_key(options.keylog.as_deref(), options.key.as_deref())`
    // (RSA key only -> KeyLog::is_empty() is false).
    let prf = HashAlg::Sha256;
    let key_len = 16usize;
    let mac = MacAlg::Sha1;
    let suite = 0x002Fu16;
    let cr = [0xa1u8; 32];
    let sr = [0xa2u8; 32];
    let rsa = RsaPrivateKey::from_pem(TEST_KEY_PKCS1).expect("test RSA key");
    let mut premaster = vec![0x03u8, 0x03];
    premaster.extend((0..46u8).map(|i| i.wrapping_mul(5)));
    let cke_body = rsa.encrypt_pkcs1_v15(&premaster).expect("encrypt premaster");
    let mut seed = Vec::new();
    seed.extend_from_slice(&cr);
    seed.extend_from_slice(&sr);
    let ms = tls12_prf(prf, &premaster, b"master secret", &seed, 48);

    let ch = record(
        22,
        0x0303,
        &hs_msg(1, &client_hello_body(&cr, "example.com", &["http/1.1"], &[suite], &[0x0303])),
    );
    let sh = record(22, 0x0303, &hs_msg(2, &server_hello_body(&sr, suite, None)));
    let cke = record(22, 0x0303, &hs_msg(16, &cke_body));
    let ccs_c = record(20, 0x0303, &[1]);
    let ccs_s = record(20, 0x0303, &[1]);
    let c_app = tls12_cbc_record(prf, key_len, mac, true, &ms, &cr, &sr, 0, 23, [0x0e; 16], HTTP_REQUEST);
    let s_app = tls12_cbc_record(prf, key_len, mac, false, &ms, &cr, &sr, 0, 23, [0x0f; 16], HTTP_RESPONSE);

    let segs = vec![
        (true, ch),
        (false, sh),
        (true, cke),
        (true, ccs_c),
        (false, ccs_s),
        (true, c_app),
        (false, s_app),
    ];
    let cap = build_capture(&segs, Opts { keylog: None, key: Some(TEST_KEY_PKCS1) });
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);
    let f6 = cap.frame(6).unwrap();
    assert!(bool_field(f6, "tls.decrypted"));
    assert_eq!(u64_field(f6, "tls.app_data.len"), HTTP_REQUEST.len() as u64);
    assert_eq!(f6.display("http.request.method"), Some("GET"));
    let f7 = cap.frame(7).unwrap();
    assert!(bool_field(f7, "tls.decrypted"));
    assert_eq!(u64_field(f7, "http.response.code"), 200);
}

#[test]
fn tls13_certificate_fields_from_encrypted_handshake() {
    // TLS 1.3 AES-128-GCM-SHA256 handshake; Certificate arrives encrypted.
    let cr = [0x11u8; 32];
    let sr = [0x22u8; 32];
    let c_hs = [0xa1u8; 32];
    let s_hs = [0xb2u8; 32];
    let c_app = [0xc3u8; 32];
    let s_app = [0xd4u8; 32];
    let der = test_cert_der(
        tlv(0x17, b"250315120000Z"),
        tlv(0x17, b"350315120000Z"),
    );
    let mut cert_body = vec![0u8]; // empty certificate_request_context
    cert_body.extend_from_slice(&tls_cert_message_body(&der));

    let ch = record(
        22,
        0x0303,
        &hs_msg(
            1,
            &client_hello_body(
                &cr,
                "example.com",
                &["http/1.1"],
                &[0x1301],
                &[0x0304, 0x0303],
            ),
        ),
    );
    let mut sh_body = Vec::new();
    sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
    sh_body.extend_from_slice(&sr);
    sh_body.push(0);
    sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
    sh_body.push(0);
    let mut exts = Vec::new();
    add_ext(&mut exts, 0x002b, &0x0304u16.to_be_bytes());
    sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&exts);
    let sh = record(22, 0x0303, &hs_msg(2, &sh_body));

    fn tls13_record(secret: &[u8], seq: u64, inner_type: u8, data: &[u8]) -> Vec<u8> {
        let (key, mut nonce) = tls13_key_iv(HashAlg::Sha256, secret, AeadAlg::Aes128Gcm.key_len());
        let seq_be = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        let mut pt = data.to_vec();
        pt.push(inner_type);
        let len = pt.len() + 16;
        let aad = [23u8, 0x03, 0x03, (len >> 8) as u8, len as u8];
        let ct = AeadAlg::Aes128Gcm.seal(&key, &nonce, &aad, &pt);
        let mut rec = vec![23u8, 0x03, 0x03, (ct.len() >> 8) as u8, ct.len() as u8];
        rec.extend_from_slice(&ct);
        rec
    }

    let mut srv_inner = Vec::new();
    srv_inner.extend_from_slice(&hs_msg(8, &[0, 0]));
    srv_inner.extend_from_slice(&hs_msg(11, &cert_body));
    srv_inner.extend_from_slice(&hs_msg(20, &[0xaa; 32]));
    let srv_enc = tls13_record(&s_hs, 0, 22, &srv_inner);
    let cli_enc = tls13_record(&c_hs, 0, 22, &hs_msg(20, &[0xbb; 32]));
    let c_req = tls13_record(&c_app, 0, 23, HTTP_REQUEST);

    let mut keylog = String::new();
    keylog.push_str(&keylog_line("CLIENT_HANDSHAKE_TRAFFIC_SECRET", &cr, &c_hs));
    keylog.push_str(&keylog_line("SERVER_HANDSHAKE_TRAFFIC_SECRET", &cr, &s_hs));
    keylog.push_str(&keylog_line("CLIENT_TRAFFIC_SECRET_0", &cr, &c_app));
    keylog.push_str(&keylog_line("SERVER_TRAFFIC_SECRET_0", &cr, &s_app));

    let segs = vec![
        (true, ch),
        (false, sh),
        (false, srv_enc),
        (true, cli_enc),
        (true, c_req),
    ];
    let cap = build_capture(&segs, Opts { keylog: Some(&keylog), key: None });
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);
    let f3 = cap.frame(3).unwrap();
    assert!(bool_field(f3, "tls.decrypted"));
    assert_eq!(f3.display("tls.handshake.cert_subject"), Some("example.com"));
    assert_eq!(
        f3.display("tls.handshake.cert_san"),
        Some("example.com,www.example.com")
    );
    assert_eq!(f3.display("tls.handshake.cert_issuer"), Some("CN=Test CA"));
    assert_eq!(
        f3.display("tls.handshake.cert_not_before"),
        Some("2025-03-15T12:00:00Z")
    );
    assert_eq!(
        f3.display("tls.handshake.cert_not_after"),
        Some("2035-03-15T12:00:00Z")
    );
    let f5 = cap.frame(5).unwrap();
    assert_eq!(f5.display("http.request.method"), Some("GET"));
}

#[test]
fn tls12_rsa_without_key_emits_note_via_capture() {
    // Keylog present (but for a different client_random) and no RSA key -> Note.
    let suite = 0x002Fu16;
    let cr = [0xb1u8; 32];
    let other = [0xb2u8; 32];
    let ch = record(
        22,
        0x0303,
        &hs_msg(1, &client_hello_body(&cr, "example.com", &["http/1.1"], &[suite], &[0x0303])),
    );
    let sh = record(22, 0x0303, &hs_msg(2, &server_hello_body(&sr_for(), suite, None)));
    let keylog = keylog_line("CLIENT_RANDOM", &other, &[0x11u8; 48]);
    let segs = vec![(true, ch), (false, sh)];
    let cap = build_capture(&segs, Opts { keylog: Some(&keylog), key: None });
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);
    let f2 = cap.frame(2).unwrap();
    assert!(
        has_expert(f2, "RSA key exchange requires server private key (open key=...)", Severity::Note),
        "expert: {:?}",
        f2.expert
    );
    assert!(!any_decrypted(&cap));
}

fn sr_for() -> [u8; 32] {
    [0xb0u8; 32]
}
