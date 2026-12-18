//! M29: TLS 1.0 / 1.1 CBC record decryption (legacy MD5/SHA1 PRF, HMAC-SHA1
//! MAC, TLS 1.0 implicit chained IV vs TLS 1.1 explicit IV).

use sharkpipe_core::bytes::{hex, internet_checksum};
use sharkpipe_core::capture::{Capture, CaptureOptions};
use sharkpipe_core::dissect::tls;
use sharkpipe_core::stream::ByteStream;
use sharkpipe_core::types::{FieldValue, Packet, RawFrame, Severity};
use sharkpipe_tlsdecrypt::cbc::{aes_cbc_encrypt, tls_cbc_encrypt, tls_cbc_mac};
use sharkpipe_tlsdecrypt::{KeyLog, MacAlg};

const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];
const CLIENT_PORT: u16 = 50000;
const SERVER_PORT: u16 = 443;
const PSH_ACK: u8 = 0x08 | 0x10;

const HTTP_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
const HTTP_REQUEST2: &[u8] = b"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n";
const HTTP_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

// ---------------------------------------------------------------------------
// Frame builders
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
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut seg = Vec::new();
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&0u32.to_be_bytes());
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

fn build_capture(segs: &[(bool, Vec<u8>)], keylog: Option<&str>) -> Capture {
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
        let seg = tcp_v4(src, dst, sport, dport, seq, PSH_ACK, payload);
        let frame = eth(0x0800, &ipv4(src, dst, 6, &seg));
        raws.push(raw(i as u32 + 1, frame));
    }
    Capture::from_raw_with_options(
        "tls10-test".into(),
        raws,
        &CaptureOptions {
            keylog: keylog.map(|s| s.to_string()),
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
// Test-local legacy (TLS 1.0/1.1) PRF + key derivation, implemented
// independently of the production code in tls.rs so the fixture cross-checks it.
// ---------------------------------------------------------------------------

fn hash_md5(d: &[u8]) -> Vec<u8> {
    sharkpipe_tlsdecrypt::md5::md5(d).to_vec()
}

fn hash_sha1(d: &[u8]) -> Vec<u8> {
    sharkpipe_tlsdecrypt::sha1::sha1(d).to_vec()
}

fn hmac_test(key: &[u8], data: &[u8], hash: fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let bs = 64usize;
    let mut k = if key.len() > bs { hash(key) } else { key.to_vec() };
    k.resize(bs, 0);
    let mut inner = Vec::with_capacity(bs + data.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let ih = hash(&inner);
    let mut outer = Vec::with_capacity(bs + ih.len());
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&ih);
    hash(&outer)
}

fn p_hash_test(secret: &[u8], seed: &[u8], len: usize, hash: fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut a = hmac_test(secret, seed, hash);
    while out.len() < len {
        let mut msg = Vec::new();
        msg.extend_from_slice(&a);
        msg.extend_from_slice(seed);
        out.extend_from_slice(&hmac_test(secret, &msg, hash));
        a = hmac_test(secret, &a, hash);
    }
    out.truncate(len);
    out
}

fn legacy_prf(secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut label_seed = Vec::new();
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);
    let half = (secret.len() + 1) / 2;
    let s1 = &secret[..half];
    let s2 = &secret[secret.len() - half..];
    let m = p_hash_test(s1, &label_seed, len, hash_md5);
    let s = p_hash_test(s2, &label_seed, len, hash_sha1);
    m.iter().zip(s.iter()).map(|(a, b)| a ^ b).collect()
}

fn legacy_master(premaster: &[u8], cr: &[u8], sr: &[u8]) -> Vec<u8> {
    let mut seed = Vec::new();
    seed.extend_from_slice(cr);
    seed.extend_from_slice(sr);
    legacy_prf(premaster, b"master secret", &seed, 48)
}

fn key_expansion(ms: &[u8], cr: &[u8], sr: &[u8], len: usize) -> Vec<u8> {
    let mut seed = Vec::new();
    seed.extend_from_slice(sr);
    seed.extend_from_slice(cr);
    legacy_prf(ms, b"key expansion", &seed, len)
}

/// TLS 1.0 key material: MAC, key, fixed IV (in key block).
fn tls10_keys(
    key_len: usize,
    mac_len: usize,
    ms: &[u8],
    cr: &[u8],
    sr: &[u8],
    is_client: bool,
) -> (Vec<u8>, Vec<u8>, [u8; 16]) {
    let kb = key_expansion(ms, cr, sr, 2 * mac_len + 2 * key_len + 32);
    let (mac_off, key_off, iv_off) = if is_client {
        (0, 2 * mac_len, 2 * mac_len + 2 * key_len)
    } else {
        (mac_len, 2 * mac_len + key_len, 2 * mac_len + 2 * key_len + 16)
    };
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&kb[iv_off..iv_off + 16]);
    (
        kb[mac_off..mac_off + mac_len].to_vec(),
        kb[key_off..key_off + key_len].to_vec(),
        iv,
    )
}

/// TLS 1.1 key material: MAC, key (no fixed IVs in the key block).
fn tls11_keys(
    key_len: usize,
    mac_len: usize,
    ms: &[u8],
    cr: &[u8],
    sr: &[u8],
    is_client: bool,
) -> (Vec<u8>, Vec<u8>) {
    let kb = key_expansion(ms, cr, sr, 2 * mac_len + 2 * key_len);
    let (mac_off, key_off) = if is_client {
        (0, 2 * mac_len)
    } else {
        (mac_len, 2 * mac_len + key_len)
    };
    (
        kb[mac_off..mac_off + mac_len].to_vec(),
        kb[key_off..key_off + key_len].to_vec(),
    )
}

// ---------------------------------------------------------------------------
// TLS building blocks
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
    version: u16,
    random: &[u8; 32],
    sni: &str,
    alpn: &[&str],
    ciphers: &[u16],
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&version.to_be_bytes());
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
    b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    b.extend_from_slice(&exts);
    b
}

fn server_hello_body(
    version: u16,
    random: &[u8; 32],
    suite: u16,
    alpn: Option<&str>,
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&version.to_be_bytes());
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

/// TLS 1.0 record: implicit IV chained from the previous ciphertext block.
#[allow(clippy::too_many_arguments)]
fn tls10_record(
    mac: MacAlg,
    mac_key: &[u8],
    key: &[u8],
    iv: &mut [u8; 16],
    seq: u64,
    ctype: u8,
    version: u16,
    pt: &[u8],
) -> Vec<u8> {
    let m = tls_cbc_mac(mac, mac_key, seq, ctype, version, pt);
    let mut data = pt.to_vec();
    data.extend_from_slice(&m);
    let pad_len = 15 - (data.len() % 16);
    data.resize(data.len() + pad_len + 1, pad_len as u8);
    let ct = aes_cbc_encrypt(key, iv, &data).expect("encrypt");
    let last = ct.len() - 16;
    iv.copy_from_slice(&ct[last..]);
    record(ctype, version, &ct)
}

/// TLS 1.1 record: explicit IV per record (first ciphertext block).
#[allow(clippy::too_many_arguments)]
fn tls11_record(
    mac: MacAlg,
    mac_key: &[u8],
    key: &[u8],
    seq: u64,
    ctype: u8,
    version: u16,
    iv: [u8; 16],
    pt: &[u8],
) -> Vec<u8> {
    let frag = tls_cbc_encrypt(mac, mac_key, key, seq, ctype, version, pt, &iv).expect("encrypt");
    record(ctype, version, &frag)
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

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// Build a complete TLS 1.0 handshake + encrypted Finished + chained app data.
fn tls10_exchange() -> (Vec<(bool, Vec<u8>)>, String) {
    let version = 0x0301u16;
    let suite = 0x002Fu16; // TLS_RSA_WITH_AES_128_CBC_SHA
    let key_len = 16usize;
    let mac = MacAlg::Sha1;

    let cr = [0x11u8; 32];
    let sr = [0x22u8; 32];
    let ms = [0x33u8; 48];

    let ch = record(
        22,
        version,
        &hs_msg(
            1,
            &client_hello_body(version, &cr, "example.com", &["http/1.1"], &[suite, 0x0035]),
        ),
    );
    let sh = record(22, version, &hs_msg(2, &server_hello_body(version, &sr, suite, None)));
    let ccs_c = record(20, version, &[1]);
    let ccs_s = record(20, version, &[1]);

    let (c_mac, c_key, mut c_iv) = tls10_keys(key_len, mac.len(), &ms, &cr, &sr, true);
    let (s_mac, s_key, mut s_iv) = tls10_keys(key_len, mac.len(), &ms, &cr, &sr, false);

    let c_fin = tls10_record(
        mac, &c_mac, &c_key, &mut c_iv, 0, 22, version, &hs_msg(20, &[0xbb; 12]),
    );
    let c_app1 = tls10_record(mac, &c_mac, &c_key, &mut c_iv, 1, 23, version, HTTP_REQUEST);
    let c_app2 = tls10_record(mac, &c_mac, &c_key, &mut c_iv, 2, 23, version, HTTP_REQUEST2);
    let s_fin = tls10_record(
        mac, &s_mac, &s_key, &mut s_iv, 0, 22, version, &hs_msg(20, &[0xaa; 12]),
    );
    let s_app = tls10_record(mac, &s_mac, &s_key, &mut s_iv, 1, 23, version, HTTP_RESPONSE);

    let keylog = keylog_line("CLIENT_RANDOM", &cr, &ms);
    let segs = vec![
        (true, ch),
        (false, sh),
        (true, ccs_c),
        (false, ccs_s),
        (true, c_fin),
        (false, s_fin),
        (true, c_app1),
        (false, s_app),
        (true, c_app2),
    ];
    (segs, keylog)
}

#[test]
fn tls10_cbc_handshake_decrypts_http() {
    let (segs, keylog) = tls10_exchange();
    let cap = build_capture(&segs, Some(&keylog));
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);

    // Frame 1: ClientHello with TLS 1.0 legacy_version and SNI/JA3.
    let f1 = cap.frame(1).unwrap();
    assert_eq!(u64_field(f1, "tls.handshake.type"), 1);
    assert_eq!(f1.display("tls.handshake.version"), Some("0x0301"));
    assert_eq!(
        f1.display("tls.handshake.extensions_server_name"),
        Some("example.com")
    );

    // Frame 2: ServerHello selects TLS 1.0 + CBC-SHA1 suite, no skip Note.
    let f2 = cap.frame(2).unwrap();
    assert_eq!(u64_field(f2, "tls.handshake.type"), 2);
    assert_eq!(f2.display("tls.handshake.version"), Some("0x0301"));
    assert_eq!(f2.display("tls.handshake.ciphersuite"), Some("0x002f"));
    assert!(!has_expert(f2, "not supported", Severity::Note));

    // Frames 5/6: encrypted Finished records (inner handshake parsed).
    let f5 = cap.frame(5).unwrap();
    assert!(bool_field(f5, "tls.decrypted"));
    assert!(f5
        .fields("tls.handshake.type")
        .any(|f| f.value == FieldValue::U64(20)));
    let f6 = cap.frame(6).unwrap();
    assert!(bool_field(f6, "tls.decrypted"));

    // Frame 7: first decrypted HTTP request (first record after Finished).
    let f7 = cap.frame(7).unwrap();
    assert!(bool_field(f7, "tls.decrypted"));
    assert_eq!(u64_field(f7, "tls.app_data.len"), HTTP_REQUEST.len() as u64);
    assert_eq!(f7.display("http.request.method"), Some("GET"));
    assert_eq!(f7.display("http.request.uri"), Some("/"));

    // Frame 8: server response.
    let f8 = cap.frame(8).unwrap();
    assert!(bool_field(f8, "tls.decrypted"));
    assert_eq!(u64_field(f8, "http.response.code"), 200);

    // Frame 9: second client record — exercises implicit IV chaining from the
    // previous record's last ciphertext block.
    let f9 = cap.frame(9).unwrap();
    assert!(bool_field(f9, "tls.decrypted"));
    assert_eq!(u64_field(f9, "tls.app_data.len"), HTTP_REQUEST2.len() as u64);
    assert_eq!(f9.display("http.request.method"), Some("GET"));
    assert_eq!(f9.display("http.request.uri"), Some("/second"));

    // Direct dissect_stream: full plaintext streams + ALPN.
    let (c2s, s2c) = streams_from(&segs);
    let kl = KeyLog::parse(&keylog);
    let outcome = tls::dissect_stream(&c2s, &s2c, Some(&kl), 0);
    assert_eq!(outcome.alpn.as_deref(), Some("http/1.1"));
    let (pc2s, ps2c) = outcome.plaintext.expect("plaintext streams");
    let mut expect_c = HTTP_REQUEST.to_vec();
    expect_c.extend_from_slice(HTTP_REQUEST2);
    assert_eq!(pc2s.bytes, expect_c);
    assert_eq!(ps2c.bytes, HTTP_RESPONSE);
}

#[test]
fn tls11_cbc_explicit_iv_decrypts_http() {
    let version = 0x0302u16;
    let suite = 0x002Fu16;
    let key_len = 16usize;
    let mac = MacAlg::Sha1;
    let cr = [0x41u8; 32];
    let sr = [0x42u8; 32];
    let ms = [0x43u8; 48];

    let ch = record(
        22,
        version,
        &hs_msg(
            1,
            &client_hello_body(version, &cr, "example.com", &["http/1.1"], &[suite]),
        ),
    );
    let sh = record(22, version, &hs_msg(2, &server_hello_body(version, &sr, suite, None)));
    let ccs_c = record(20, version, &[1]);
    let ccs_s = record(20, version, &[1]);

    let (c_mac, c_key) = tls11_keys(key_len, mac.len(), &ms, &cr, &sr, true);
    let (s_mac, s_key) = tls11_keys(key_len, mac.len(), &ms, &cr, &sr, false);

    // Explicit IV in each record (distinct values).
    let c_app = tls11_record(mac, &c_mac, &c_key, 0, 23, version, [0x51; 16], HTTP_REQUEST);
    let s_app = tls11_record(mac, &s_mac, &s_key, 0, 23, version, [0x52; 16], HTTP_RESPONSE);
    let c_app2 = tls11_record(
        mac, &c_mac, &c_key, 1, 23, version, [0x53; 16], HTTP_REQUEST2,
    );

    let keylog = keylog_line("CLIENT_RANDOM", &cr, &ms);
    let segs = vec![
        (true, ch),
        (false, sh),
        (true, ccs_c),
        (false, ccs_s),
        (true, c_app),
        (false, s_app),
        (true, c_app2),
    ];
    let cap = build_capture(&segs, Some(&keylog));
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);

    let f2 = cap.frame(2).unwrap();
    assert_eq!(f2.display("tls.handshake.version"), Some("0x0302"));
    assert_eq!(f2.display("tls.handshake.ciphersuite"), Some("0x002f"));
    assert!(!has_expert(f2, "not supported", Severity::Note));

    let f5 = cap.frame(5).unwrap();
    assert!(bool_field(f5, "tls.decrypted"));
    assert_eq!(u64_field(f5, "tls.app_data.len"), HTTP_REQUEST.len() as u64);
    assert_eq!(f5.display("http.request.method"), Some("GET"));
    assert_eq!(f5.display("http.request.uri"), Some("/"));

    let f6 = cap.frame(6).unwrap();
    assert!(bool_field(f6, "tls.decrypted"));
    assert_eq!(u64_field(f6, "http.response.code"), 200);

    let f7 = cap.frame(7).unwrap();
    assert!(bool_field(f7, "tls.decrypted"));
    assert_eq!(f7.display("http.request.uri"), Some("/second"));

    let (c2s, s2c) = streams_from(&segs);
    let kl = KeyLog::parse(&keylog);
    let outcome = tls::dissect_stream(&c2s, &s2c, Some(&kl), 0);
    let (pc2s, ps2c) = outcome.plaintext.expect("plaintext streams");
    let mut expect_c = HTTP_REQUEST.to_vec();
    expect_c.extend_from_slice(HTTP_REQUEST2);
    assert_eq!(pc2s.bytes, expect_c);
    assert_eq!(ps2c.bytes, HTTP_RESPONSE);
}

#[test]
fn tls10_rsa_key_exchange_uses_legacy_prf() {
    // RSA key exchange for TLS 1.0: master secret must come from the
    // MD5/SHA1 PRF, not the TLS 1.2 SHA-256 PRF.
    use sharkpipe_tlsdecrypt::rsa::RsaPrivateKey;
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
    let version = 0x0301u16;
    let suite = 0x002Fu16;
    let key_len = 16usize;
    let mac = MacAlg::Sha1;
    let cr = [0x61u8; 32];
    let sr = [0x62u8; 32];
    let rsa = RsaPrivateKey::from_pem(TEST_KEY_PKCS1).expect("test RSA key");
    let mut premaster = vec![0x03u8, 0x01];
    premaster.extend((0..46u8).map(|i| i.wrapping_mul(7).wrapping_add(3)));
    let cke_body = rsa.encrypt_pkcs1_v15(&premaster).expect("encrypt premaster");
    let ms = legacy_master(&premaster, &cr, &sr);

    let ch = record(
        22,
        version,
        &hs_msg(1, &client_hello_body(version, &cr, "example.com", &[], &[suite])),
    );
    let sh = record(22, version, &hs_msg(2, &server_hello_body(version, &sr, suite, None)));
    let shd = record(22, version, &hs_msg(14, &[]));
    let cke = record(22, version, &hs_msg(16, &cke_body));
    let ccs_c = record(20, version, &[1]);
    let ccs_s = record(20, version, &[1]);
    let (c_mac, c_key, mut c_iv) = tls10_keys(key_len, mac.len(), &ms, &cr, &sr, true);
    let (s_mac, s_key, mut s_iv) = tls10_keys(key_len, mac.len(), &ms, &cr, &sr, false);
    let c_app = tls10_record(mac, &c_mac, &c_key, &mut c_iv, 0, 23, version, HTTP_REQUEST);
    let s_app = tls10_record(mac, &s_mac, &s_key, &mut s_iv, 0, 23, version, HTTP_RESPONSE);

    let segs = vec![
        (true, ch),
        (false, sh),
        (false, shd),
        (true, cke),
        (true, ccs_c),
        (false, ccs_s),
        (true, c_app),
        (false, s_app),
    ];
    let kl = KeyLog::parse_with_key(None, Some(TEST_KEY_PKCS1));
    let (c2s, s2c) = streams_from(&segs);
    let outcome = tls::dissect_stream(&c2s, &s2c, Some(&kl), 0);
    let (pc2s, ps2c) = outcome.plaintext.expect("plaintext from TLS 1.0 RSA kx");
    assert_eq!(pc2s.bytes, HTTP_REQUEST);
    assert_eq!(ps2c.bytes, HTTP_RESPONSE);
}

#[test]
fn unsupported_version_cbc_emits_note_and_does_not_decrypt() {
    // ServerHello legacy_version SSL 3.0 (0x0300): not supported -> Note.
    let version = 0x0300u16;
    let suite = 0x002Fu16;
    let cr = [0x71u8; 32];
    let sr = [0x72u8; 32];
    let ms = [0x73u8; 48];
    let ch = record(
        22,
        0x0301,
        &hs_msg(1, &client_hello_body(0x0301, &cr, "example.com", &[], &[suite])),
    );
    let sh = record(22, version, &hs_msg(2, &server_hello_body(version, &sr, suite, None)));
    let ccs = record(20, 0x0301, &[1]);
    let app = record(23, 0x0301, &[0u8; 48]);

    let keylog = keylog_line("CLIENT_RANDOM", &cr, &ms);
    let segs = vec![(true, ch), (false, sh), (true, ccs), (true, app)];
    let cap = build_capture(&segs, Some(&keylog));
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);
    let f2 = cap.frame(2).unwrap();
    assert!(has_expert(f2, "not supported", Severity::Note));
    assert!(!any_decrypted(&cap));
}

#[test]
fn tls10_tampered_and_truncated_records_do_not_panic() {
    let (segs, keylog) = tls10_exchange();

    // Tamper with the second client app record (frame 9): flip last byte.
    let mut bad_segs = segs.clone();
    let last = bad_segs[8].1.len() - 1;
    bad_segs[8].1[last] ^= 0xff;
    let cap = build_capture(&bad_segs, Some(&keylog));
    assert!(cap.invariants.ok, "invariants: {:#?}", cap.invariants);
    let f9 = cap.frame(9).unwrap();
    assert!(has_expert(f9, "TLS record decryption failed", Severity::Warn));
    // Frame 7 (before the tampered record) still decrypts.
    let f7 = cap.frame(7).unwrap();
    assert!(bool_field(f7, "tls.decrypted"));

    // Truncated record payload in a capture: incomplete TLS record -> Note, no panic.
    let mut trunc_segs = segs.clone();
    let rec = trunc_segs[6].1.clone();
    trunc_segs[6].1 = rec[..rec.len() - 5].to_vec();
    let cap2 = build_capture(&trunc_segs, Some(&keylog));
    assert!(cap2.invariants.ok, "invariants: {:#?}", cap2.invariants);

    // Direct dissect_stream on truncated streams: never panic.
    let (c2s, s2c) = streams_from(&segs);
    let kl = KeyLog::parse(&keylog);
    for cut in (0..=c2s.bytes.len()).step_by(3) {
        let mut tc = ByteStream::new();
        tc.push(1, &c2s.bytes[..cut]);
        let _ = tls::dissect_stream(&tc, &s2c, Some(&kl), 0);
    }
    for cut in (0..=s2c.bytes.len()).step_by(3) {
        let mut ts = ByteStream::new();
        ts.push(1, &s2c.bytes[..cut]);
        let _ = tls::dissect_stream(&c2s, &ts, Some(&kl), 0);
    }
}
