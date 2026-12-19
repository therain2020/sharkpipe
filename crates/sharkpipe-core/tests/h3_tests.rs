//! HTTP/3 (RFC 9114) + QPACK (RFC 9204) tests.
//!
//! Covers the RFC 9204 Appendix B encoding/decoding examples at the QPACK
//! API level and end-to-end HTTP/3 frame dissection over a synthetic,
//! keylog-decrypted QUIC connection.

use sharkpipe_core::bytes::{hex, internet_checksum};
use sharkpipe_core::capture::{Capture, CaptureOptions};
use sharkpipe_core::dissect::qpack;
use sharkpipe_core::types::{FieldValue, Packet, RawFrame};
use sharkpipe_tlsdecrypt::{hkdf_expand_label, hkdf_extract, AeadAlg, HashAlg};

fn hex_bytes(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    assert!(s.len() % 2 == 0);
    s.chunks_exact(2)
        .map(|c| {
            let hi = (c[0] as char).to_digit(16).unwrap() as u8;
            let lo = (c[1] as char).to_digit(16).unwrap() as u8;
            (hi << 4) | lo
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Field access helpers
// ---------------------------------------------------------------------------

fn f_u64(pkt: &Packet, name: &str) -> Option<u64> {
    pkt.fields(name).find_map(|f| match f.value {
        FieldValue::U64(v) => Some(v),
        _ => None,
    })
}

fn f_str<'a>(pkt: &'a Packet, name: &str) -> Option<&'a str> {
    pkt.fields(name).find_map(|f| f.value.as_str())
}

fn all_u64(pkt: &Packet, name: &str) -> Vec<u64> {
    pkt.fields(name)
        .filter_map(|f| match f.value {
            FieldValue::U64(v) => Some(v),
            _ => None,
        })
        .collect()
}

fn assert_invariants(cap: &Capture) {
    assert!(cap.invariants.ok, "invariants failed: {:#?}", cap.invariants);
}

// ---------------------------------------------------------------------------
// QPACK RFC 9204 Appendix B vectors
// ---------------------------------------------------------------------------

#[test]
fn qpack_rfc9204_b1_literal_field_line_with_name_reference() {
    // B.1: 0000 510b 2f69 6e64 6578 2e68 746d 6c
    // RIC=0, Base=0; Literal Field Line with Name Reference, Static Index=1
    // (:path=/index.html).
    let data = hex_bytes("0000510b2f696e6465782e68746d6c");
    let table = qpack::DynamicTable::default();
    let fs = qpack::decode_field_section(&table, &data);
    assert_eq!(fs.error, None);
    assert_eq!(fs.required_insert_count, 0);
    assert_eq!(fs.base, 0);
    assert!(!fs.blocked);
    assert_eq!(fs.unresolved, 0);
    assert_eq!(
        fs.headers,
        vec![(":path".to_string(), "/index.html".to_string())]
    );
}

#[test]
fn qpack_rfc9204_b2_b3_b4_b5_dynamic_table_and_instruction_stream() {
    let mut table = qpack::DynamicTable::default();

    // B.2 encoder stream:
    //  3fbd01                    Set Dynamic Table Capacity=220
    //  c00f "www.example.com"    Insert With Name Reference, Static Index=0 (:authority)
    //  c10c "/sample/path"       Insert With Name Reference, Static Index=1 (:path)
    let enc_b2 = hex_bytes(
        "3fbd01\
         c00f7777772e6578616d706c652e636f6d\
         c10c2f73616d706c652f70617468",
    );
    let mut pos = 0usize;
    let n = qpack::process_encoder_instructions(&mut table, &enc_b2, &mut pos).unwrap();
    assert_eq!(n, 3);
    assert_eq!(pos, enc_b2.len());
    assert_eq!(table.capacity(), 220);
    assert_eq!(table.insert_count(), 2);
    assert_eq!(table.size(), 106);
    assert_eq!(table.len(), 2);
    assert_eq!(table.get_abs(0), Some((":authority", "www.example.com")));
    assert_eq!(table.get_abs(1), Some((":path", "/sample/path")));

    // B.2 stream 4: 0381 1011 -> RIC=2, Base=0; post-base indices 0 and 1.
    let fs = qpack::decode_field_section(&table, &hex_bytes("03811011"));
    assert_eq!(fs.error, None);
    assert_eq!(fs.required_insert_count, 2);
    assert_eq!(fs.base, 0);
    assert!(!fs.blocked);
    assert_eq!(fs.unresolved, 0);
    assert_eq!(
        fs.headers,
        vec![
            (":authority".to_string(), "www.example.com".to_string()),
            (":path".to_string(), "/sample/path".to_string()),
        ]
    );

    // B.3 encoder stream: 4a "custom-key" 0c "custom-value" (insert with literal name).
    let enc_b3 = hex_bytes("4a637573746f6d2d6b65790c637573746f6d2d76616c7565");
    let mut pos = 0usize;
    let n = qpack::process_encoder_instructions(&mut table, &enc_b3, &mut pos).unwrap();
    assert_eq!(n, 1);
    assert_eq!(pos, enc_b3.len());
    assert_eq!(table.insert_count(), 3);
    assert_eq!(table.size(), 160);
    assert_eq!(table.get_abs(2), Some(("custom-key", "custom-value")));

    // B.4 encoder stream: 02 = Duplicate (Relative Index=2 -> Absolute 0).
    let mut pos = 0usize;
    let n = qpack::process_encoder_instructions(&mut table, &hex_bytes("02"), &mut pos).unwrap();
    assert_eq!(n, 1);
    assert_eq!(table.insert_count(), 4);
    assert_eq!(table.size(), 217);
    assert_eq!(table.get_abs(3), Some((":authority", "www.example.com")));

    // B.4 stream 8: 0500 80 c1 81
    // RIC=4, Base=4; dynamic abs 3; static 1 (:path=/); dynamic abs 2.
    let fs = qpack::decode_field_section(&table, &hex_bytes("050080c181"));
    assert_eq!(fs.error, None);
    assert_eq!(fs.required_insert_count, 4);
    assert_eq!(fs.base, 4);
    assert_eq!(fs.unresolved, 0);
    assert_eq!(
        fs.headers,
        vec![
            (":authority".to_string(), "www.example.com".to_string()),
            (":path".to_string(), "/".to_string()),
            ("custom-key".to_string(), "custom-value".to_string()),
        ]
    );

    // B.5 encoder stream: 81 0d "custom-value2" = Insert With Name Reference,
    // Dynamic Table Relative Index=1 (Absolute 2 = custom-key), evicting abs 0.
    let enc_b5 = hex_bytes("810d637573746f6d2d76616c756532");
    let mut pos = 0usize;
    let n = qpack::process_encoder_instructions(&mut table, &enc_b5, &mut pos).unwrap();
    assert_eq!(n, 1);
    assert_eq!(table.insert_count(), 5);
    assert_eq!(table.size(), 215);
    assert_eq!(table.len(), 4);
    assert_eq!(table.get_abs(0), None, "oldest entry evicted");
    assert_eq!(table.get_abs(1), Some((":path", "/sample/path")));
    assert_eq!(table.get_abs(4), Some(("custom-key", "custom-value2")));
}

#[test]
fn qpack_partial_encoder_instruction_is_not_consumed() {
    let mut table = qpack::DynamicTable::default();
    // Set capacity 220 then an incomplete Insert With Name Reference.
    let data = hex_bytes("3fbd01c00f7777772e6578");
    let mut pos = 0usize;
    let n = qpack::process_encoder_instructions(&mut table, &data, &mut pos).unwrap();
    assert_eq!(n, 1);
    assert_eq!(pos, 3, "only the Set Capacity instruction consumed");
    assert_eq!(table.insert_count(), 0);
    // Retry with the complete encoder stream from `pos`.
    let full = hex_bytes(
        "3fbd01\
         c00f7777772e6578616d706c652e636f6d",
    );
    let n = qpack::process_encoder_instructions(&mut table, &full, &mut pos).unwrap();
    assert_eq!(n, 1);
    assert_eq!(table.insert_count(), 1);
    assert_eq!(table.get_abs(0), Some((":authority", "www.example.com")));
}

#[test]
fn qpack_static_and_literal_decoding_without_dynamic_table() {
    let table = qpack::DynamicTable::default();
    // Prefix 00 00, then:
    //  D1          Indexed Field Line, Static 17 (:method GET)
    //  D7          Indexed Field Line, Static 23 (:scheme https)
    //  50 0b ...   Literal With Name Reference, Static 0 (:authority) "example.com"
    //  51 0b ...   Literal With Name Reference, Static 1 (:path) "/index.html"
    //  5f 50 04 .. Literal With Name Reference, Static 95 (user-agent; 4-bit
    //              prefix 15 + continuation 80 -> 95) "test"
    //  27 03 "user-agent" 04 "test"  Literal Field Line with Literal Name
    let mut data = hex_bytes("0000d1d7");
    data.push(0x50);
    data.push(11);
    data.extend_from_slice(b"example.com");
    data.push(0x51);
    data.push(11);
    data.extend_from_slice(b"/index.html");
    data.push(0x5f);
    data.push(0x50);
    data.push(4);
    data.extend_from_slice(b"test");
    data.push(0x27);
    data.push(0x03);
    data.extend_from_slice(b"user-agent");
    data.push(0x04);
    data.extend_from_slice(b"test");

    let fs = qpack::decode_field_section(&table, &data);
    assert_eq!(fs.error, None);
    assert_eq!(fs.unresolved, 0);
    assert_eq!(
        fs.headers,
        vec![
            (":method".to_string(), "GET".to_string()),
            (":scheme".to_string(), "https".to_string()),
            (":authority".to_string(), "example.com".to_string()),
            (":path".to_string(), "/index.html".to_string()),
            ("user-agent".to_string(), "test".to_string()),
            ("user-agent".to_string(), "test".to_string()),
        ]
    );
}

#[test]
fn qpack_dynamic_reference_without_table_is_skipped_gracefully() {
    let table = qpack::DynamicTable::default();
    // Prefix: RIC=2 encoded with MaxEntries=0 -> error, no headers, no panic.
    let fs = qpack::decode_field_section(&table, &[0x02, 0x00, 0x80]);
    assert!(fs.error.is_some());
    assert!(fs.headers.is_empty());
    // Prefix 00 00 + dynamic indexed (0x80 = T=0, idx 0): unresolved but no error.
    let fs = qpack::decode_field_section(&table, &[0x00, 0x00, 0x80]);
    assert_eq!(fs.error, None);
    assert_eq!(fs.unresolved, 1);
    assert!(fs.headers.is_empty());
    // Truncated garbage never panics.
    for len in 0..6usize {
        let data = vec![0xffu8; len];
        let _ = qpack::decode_field_section(&table, &data);
    }
}

#[test]
fn qpack_huffman_literal_in_field_section() {
    let table = qpack::DynamicTable::default();
    // Prefix 00 00; Literal Field Line With Literal Name: 001 N=0 H=1 with a
    // 3-bit prefix name length 12 (0x2f, continuation 5) encoding Huffman
    // "www.example.com", then plain value "x".
    let mut data = vec![0x00, 0x00];
    data.push(0x20 | 0x08 | 0x07);
    data.push(12 - 7);
    data.extend_from_slice(&[
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ]);
    data.push(0x01);
    data.push(b'x');
    let fs = qpack::decode_field_section(&table, &data);
    assert_eq!(fs.error, None);
    assert_eq!(
        fs.headers,
        vec![("www.example.com".to_string(), "x".to_string())]
    );
}

// ---------------------------------------------------------------------------
// Synthetic QUIC capture helpers (QUIC v1, RFC 9001 key derivation)
// ---------------------------------------------------------------------------

const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];
const CLIENT_PORT: u16 = 50000;
const SERVER_PORT: u16 = 443;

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

fn eth(payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&DST_MAC);
    v.extend_from_slice(&SRC_MAC);
    v.extend_from_slice(&0x0800u16.to_be_bytes());
    v.extend_from_slice(payload);
    v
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

fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn quic_frame(number: u32, payload: &[u8], from_client: bool) -> RawFrame {
    let (src, dst, sport, dport) = if from_client {
        (CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT)
    } else {
        (SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT)
    };
    let seg = udp(sport, dport, payload);
    raw(number, eth(&ipv4(src, dst, 17, &seg)))
}

const V1_LABELS: (&str, &str, &str) = ("quic key", "quic iv", "quic hp");
const V1_SALT_HEX: &str = "38762cf7f55934b34d179ae6a4c80cadccbb7f0a";

struct Keys {
    alg: AeadAlg,
    key: Vec<u8>,
    iv: [u8; 12],
    hp: Vec<u8>,
}

fn keys_from_secret(secret: &[u8], alg: AeadAlg, labels: (&str, &str, &str)) -> Keys {
    let hash = HashAlg::Sha256;
    let kl = alg.key_len();
    let key = hkdf_expand_label(hash, secret, labels.0, &[], kl);
    let iv_v = hkdf_expand_label(hash, secret, labels.1, &[], 12);
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_v[..12]);
    let hp = hkdf_expand_label(hash, secret, labels.2, &[], kl);
    Keys { alg, key, iv, hp }
}

fn initial_keys(dcid: &[u8], client: bool) -> Keys {
    let salt = hex_bytes(V1_SALT_HEX);
    let initial_secret = hkdf_extract(HashAlg::Sha256, &salt, dcid);
    let label = if client { "client in" } else { "server in" };
    let secret = hkdf_expand_label(HashAlg::Sha256, &initial_secret, label, &[], 32);
    keys_from_secret(&secret, AeadAlg::Aes128Gcm, V1_LABELS)
}

fn hp_mask_for_test(hp_key: &[u8], alg: AeadAlg, sample: &[u8]) -> [u8; 5] {
    let mut m = [0u8; 5];
    match alg {
        AeadAlg::Aes128Gcm | AeadAlg::Aes256Gcm => {
            let aes = sharkpipe_tlsdecrypt::aes::Aes::new(hp_key).unwrap();
            let mut b = [0u8; 16];
            b.copy_from_slice(&sample[..16]);
            let out = aes.encrypt_block(&b);
            m.copy_from_slice(&out[..5]);
        }
        AeadAlg::ChaCha20Poly1305 => {
            let mut k = [0u8; 32];
            k.copy_from_slice(hp_key);
            let ctr = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sample[4..16]);
            let out = sharkpipe_tlsdecrypt::chacha20::block(&k, ctr, &nonce);
            m.copy_from_slice(&out[..5]);
        }
    }
    m
}

fn enc_varint(v: u64) -> Vec<u8> {
    if v < 64 {
        vec![v as u8]
    } else if v < 16384 {
        vec![0x40 | ((v >> 8) as u8), (v & 0xff) as u8]
    } else if v < (1u64 << 30) {
        vec![
            0x80 | ((v >> 24) as u8),
            ((v >> 16) & 0xff) as u8,
            ((v >> 8) & 0xff) as u8,
            (v & 0xff) as u8,
        ]
    } else {
        let mut out = vec![0xc0 | ((v >> 56) as u8)];
        for shift in (0..7).rev() {
            out.push(((v >> (shift * 8)) & 0xff) as u8);
        }
        out
    }
}

fn seal_and_protect(
    mut hdr: Vec<u8>,
    pn_offset: usize,
    pn: u64,
    pn_len: usize,
    plaintext: Vec<u8>,
    k: &Keys,
) -> Vec<u8> {
    let mut nonce = k.iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }
    let ct = k.alg.seal(&k.key, &nonce, &hdr, &plaintext);
    assert!(!ct.is_empty(), "seal failed");
    let sample_start = 4 - pn_len;
    let sample = &ct[sample_start..sample_start + 16];
    let mask = hp_mask_for_test(&k.hp, k.alg, sample);
    // RFC 9001 §5.4.1: long headers mask the low 4 bits of the first byte,
    // short headers mask the low 5 bits.
    let first_mask = if hdr[0] & 0x80 != 0 { 0x0f } else { 0x1f };
    hdr[0] ^= mask[0] & first_mask;
    for i in 0..pn_len {
        hdr[pn_offset + i] ^= mask[1 + i];
    }
    hdr.extend_from_slice(&ct);
    hdr
}

fn protect_long(
    ptype: u8,
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    pn_len: usize,
    mut plaintext: Vec<u8>,
    k: &Keys,
) -> Vec<u8> {
    let min_plain = 4usize.saturating_sub(pn_len);
    while plaintext.len() < min_plain {
        plaintext.push(0x00);
    }
    let mut hdr = Vec::new();
    hdr.push(0xc0 | (ptype << 4) | ((pn_len - 1) as u8));
    hdr.extend_from_slice(&version.to_be_bytes());
    hdr.push(dcid.len() as u8);
    hdr.extend_from_slice(dcid);
    hdr.push(scid.len() as u8);
    hdr.extend_from_slice(scid);
    if ptype == 0 {
        hdr.push(0x00);
    }
    let length = pn_len + plaintext.len() + 16;
    hdr.extend_from_slice(&enc_varint(length as u64));
    let pn_offset = hdr.len();
    for i in 0..pn_len {
        hdr.push(((pn >> (8 * (pn_len - 1 - i))) & 0xff) as u8);
    }
    seal_and_protect(hdr, pn_offset, pn, pn_len, plaintext, k)
}

fn protect_short(dcid: &[u8], pn: u64, pn_len: usize, mut plaintext: Vec<u8>, k: &Keys) -> Vec<u8> {
    let min_plain = 4usize.saturating_sub(pn_len);
    while plaintext.len() < min_plain {
        plaintext.push(0x00);
    }
    let mut hdr = Vec::new();
    hdr.push(0x40 | ((pn_len - 1) as u8));
    hdr.extend_from_slice(dcid);
    let pn_offset = hdr.len();
    for i in 0..pn_len {
        hdr.push(((pn >> (8 * (pn_len - 1 - i))) & 0xff) as u8);
    }
    seal_and_protect(hdr, pn_offset, pn, pn_len, plaintext, k)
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

fn sni_ext_data(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut out = Vec::new();
    out.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    out.push(0);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out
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

fn client_hello_body(random: &[u8; 32], sni: &str, alpn: &[&str]) -> Vec<u8> {
    let ciphers: [u16; 1] = [0x1301];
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
    let versions: [u16; 1] = [0x0304];
    let mut sv = vec![(versions.len() * 2) as u8];
    for v in versions {
        sv.extend_from_slice(&v.to_be_bytes());
    }
    add_ext(&mut exts, 0x002b, &sv);
    b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    b.extend_from_slice(&exts);
    b
}

fn server_hello_body(random: &[u8; 32], suite: u16, version: u16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x0303u16.to_be_bytes());
    b.extend_from_slice(random);
    b.push(0);
    b.extend_from_slice(&suite.to_be_bytes());
    b.push(0);
    let mut exts = Vec::new();
    add_ext(&mut exts, 0x002b, &version.to_be_bytes());
    b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    b.extend_from_slice(&exts);
    b
}

fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut v = vec![0x06];
    v.extend_from_slice(&enc_varint(offset));
    v.extend_from_slice(&enc_varint(data.len() as u64));
    v.extend_from_slice(data);
    v
}

/// QUIC STREAM frame (STREAM | LEN | FIN unless `fin` is false) carrying
/// `data` at `offset` on stream `sid`.
fn stream_frame(sid: u64, offset: u64, data: &[u8], fin: bool, with_offset: bool) -> Vec<u8> {
    let mut ftype = 0x0au8; // STREAM | LEN
    if fin {
        ftype |= 0x01;
    }
    if with_offset {
        ftype |= 0x04;
    }
    let mut v = vec![ftype];
    v.extend_from_slice(&enc_varint(sid));
    if with_offset {
        v.extend_from_slice(&enc_varint(offset));
    }
    v.extend_from_slice(&enc_varint(data.len() as u64));
    v.extend_from_slice(data);
    v
}

/// HTTP/3 frame: type varint, length varint, payload.
fn h3_frame(ftype: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = enc_varint(ftype);
    v.extend_from_slice(&enc_varint(payload.len() as u64));
    v.extend_from_slice(payload);
    v
}

struct ConnSecrets {
    random: [u8; 32],
    c_hs: [u8; 32],
    s_hs: [u8; 32],
    c_app: [u8; 32],
    s_app: [u8; 32],
    cid_c: Vec<u8>,
    cid_s: Vec<u8>,
    cid_srv: Vec<u8>,
}

impl ConnSecrets {
    fn new() -> Self {
        ConnSecrets {
            random: std::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(0x21)),
            c_hs: [0x11u8; 32],
            s_hs: [0x22u8; 32],
            c_app: [0x33u8; 32],
            s_app: [0x44u8; 32],
            cid_c: hex_bytes("0102030405060708"),
            cid_s: hex_bytes("a1a2a3a4a5a6a7a8"),
            cid_srv: hex_bytes("b1b2b3b4b5b6b7b8"),
        }
    }

    fn keylog_text(&self) -> String {
        let r = hex(&self.random);
        format!(
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET {r} {}\nSERVER_HANDSHAKE_TRAFFIC_SECRET {r} {}\nCLIENT_TRAFFIC_SECRET_0 {r} {}\nSERVER_TRAFFIC_SECRET_0 {r} {}\n",
            hex(&self.c_hs),
            hex(&self.s_hs),
            hex(&self.c_app),
            hex(&self.s_app),
        )
    }

    fn capture(&self, frames: Vec<RawFrame>) -> Capture {
        Capture::from_raw_with_options(
            "h3-synth".into(),
            frames,
            &CaptureOptions {
                keylog: Some(self.keylog_text()),
                ..Default::default()
            },
        )
    }

    fn initial_frame(&self, number: u32, sni: &str) -> RawFrame {
        let body = client_hello_body(&self.random, sni, &["h3"]);
        let plain = crypto_frame(0, &hs_msg(1, &body));
        let pkt = protect_long(
            0,
            0x00000001,
            &self.cid_c,
            &self.cid_s,
            0,
            2,
            plain,
            &initial_keys(&self.cid_c, true),
        );
        quic_frame(number, &pkt, true)
    }

    fn server_handshake_frame(&self, number: u32) -> RawFrame {
        let sh = server_hello_body(&[0x99u8; 32], 0x1301, 0x0304);
        let plain = crypto_frame(0, &hs_msg(2, &sh));
        let keys = keys_from_secret(&self.s_hs, AeadAlg::Aes128Gcm, V1_LABELS);
        let pkt = protect_long(2, 0x00000001, &self.cid_s, &self.cid_srv, 1, 2, plain, &keys);
        quic_frame(number, &pkt, false)
    }

    fn client_1rtt(&self, plain: Vec<u8>, pn: u64) -> Vec<u8> {
        let keys = keys_from_secret(&self.c_app, AeadAlg::Aes128Gcm, V1_LABELS);
        protect_short(&self.cid_srv, pn, 2, plain, &keys)
    }

    fn server_1rtt(&self, plain: Vec<u8>, pn: u64) -> Vec<u8> {
        let keys = keys_from_secret(&self.s_app, AeadAlg::Aes128Gcm, V1_LABELS);
        protect_short(&self.cid_s, pn, 2, plain, &keys)
    }
}

// ---------------------------------------------------------------------------
// End-to-end HTTP/3 tests
// ---------------------------------------------------------------------------

#[test]
fn http3_request_headers_and_response_decoded_from_quic_streams() {
    let s = ConnSecrets::new();

    // QPACK field section for the request (static table + literals, RIC=0):
    //   00 00                prefix: RIC=0, Delta Base=0
    //   d1                   :method GET (static 17)
    //   d7                   :scheme https (static 23)
    //   50 0b "example.com"  :authority (static name 0) "example.com"
    //   51 0b "/index.html"  :path (static name 1) "/index.html"
    //   27 03 "user-agent" 0e "sharkpipe-test"  literal name + value
    let mut req_block: Vec<u8> = vec![0x00, 0x00, 0xd1, 0xd7];
    req_block.push(0x50);
    req_block.push(11);
    req_block.extend_from_slice(b"example.com");
    req_block.push(0x51);
    req_block.push(11);
    req_block.extend_from_slice(b"/index.html");
    req_block.push(0x27);
    req_block.push(0x03);
    req_block.extend_from_slice(b"user-agent");
    req_block.push(0x0e);
    req_block.extend_from_slice(b"sharkpipe-test");

    let req_headers_frame = h3_frame(0x1, &req_block);
    // Client stream 0: HEADERS then DATA "ping".
    let mut client_stream = req_headers_frame.clone();
    client_stream.extend_from_slice(&h3_frame(0x0, b"ping"));
    let client_plain = stream_frame(0, 0, &client_stream, true, false);
    let client_pkt = s.client_1rtt(client_plain, 1);

    // Server response on stream 1: HEADERS (:status 200, content-type) + DATA.
    //   00 00  d9 f4  -> :status 200 (static 25), content-type text/css? no:
    //   f4 = static 52 = content-type: text/html; charset=utf-8
    let resp_block: Vec<u8> = vec![0x00, 0x00, 0xd9, 0xf4];
    let mut server_stream = h3_frame(0x1, &resp_block);
    server_stream.extend_from_slice(&h3_frame(0x0, b"hello"));
    let server_plain = stream_frame(1, 0, &server_stream, true, false);
    let server_pkt = s.server_1rtt(server_plain, 1);

    let cap = s.capture(vec![
        s.initial_frame(1, "h3.example"),
        s.server_handshake_frame(2),
        quic_frame(3, &client_pkt, true),
        quic_frame(4, &server_pkt, false),
    ]);
    assert_invariants(&cap);

    // Frame 3: client request HEADERS + DATA.
    let p3 = cap.frame(3).unwrap();
    assert!(p3.has_protocol("http3"), "http3 layer attached to frame 3");
    assert_eq!(p3.top_protocol, "http3");
    assert_eq!(all_u64(p3, "http3.frame_type"), vec![1, 0]);
    assert_eq!(
        all_u64(p3, "http3.frame_length"),
        vec![req_block.len() as u64, 4]
    );
    assert_eq!(f_str(p3, "http.request.method"), Some("GET"));
    assert_eq!(f_str(p3, "http.host"), Some("example.com"));
    assert_eq!(f_str(p3, "http.request.uri"), Some("/index.html"));
    assert_eq!(f_str(p3, "http.user_agent"), Some("sharkpipe-test"));
    assert_eq!(p3.info, "DATA[0] len=4");
    // http3 layers are reassembled (excluded from byte tiling).
    let h3_layers: Vec<_> = p3.layers.iter().filter(|l| l.protocol == "http3").collect();
    assert_eq!(h3_layers.len(), 2, "one layer per HTTP/3 frame");
    assert!(h3_layers.iter().all(|l| l.reassembled));

    // Frame 4: server response HEADERS + DATA.
    let p4 = cap.frame(4).unwrap();
    assert!(p4.has_protocol("http3"), "http3 layer attached to frame 4");
    assert_eq!(all_u64(p4, "http3.frame_type"), vec![1, 0]);
    assert_eq!(all_u64(p4, "http3.frame_length"), vec![4, 5]);
    assert_eq!(f_u64(p4, "http.response.code"), Some(200));
    assert_eq!(f_u64(p4, "http3.frame_length"), Some(4));

    // Connection 1-RTT packets carry STREAM frames (STREAM|LEN|FIN) as before.
    assert_eq!(all_u64(p3, "quic.frame.type"), vec![0x0b]);
    assert_eq!(all_u64(p4, "quic.frame.type"), vec![0x0b]);
}

#[test]
fn http3_request_split_across_quic_packets_attaches_to_completing_frame() {
    let s = ConnSecrets::new();
    let req_block: Vec<u8> = {
        let mut b = vec![0x00, 0x00, 0xd1];
        b.push(0x50);
        b.push(11);
        b.extend_from_slice(b"example.com");
        b.push(0x51);
        b.push(11);
        b.extend_from_slice(b"/index.html");
        b
    };
    let h3 = h3_frame(0x1, &req_block);
    // Split the HEADERS frame across two QUIC packets (same stream, offsets).
    let part1 = &h3[..6];
    let part2 = &h3[6..];

    let pkt1 = s.client_1rtt(stream_frame(0, 0, part1, false, true), 1);
    let pkt2 = s.client_1rtt(
        stream_frame(0, part1.len() as u64, part2, true, true),
        2,
    );

    let cap = s.capture(vec![
        s.initial_frame(1, "h3.example"),
        s.server_handshake_frame(2),
        quic_frame(3, &pkt1, true),
        quic_frame(4, &pkt2, true),
    ]);
    assert_invariants(&cap);

    // Frame 3 has QUIC STREAM data but no complete HTTP/3 frame yet.
    let p3 = cap.frame(3).unwrap();
    assert!(p3.has_protocol("quic"));
    assert!(!p3.has_protocol("http3"));

    // Frame 4 completes the HEADERS frame -> http3 layer attached here.
    let p4 = cap.frame(4).unwrap();
    assert!(p4.has_protocol("http3"));
    assert_eq!(f_u64(p4, "http3.frame_type"), Some(1));
    assert_eq!(f_str(p4, "http.request.method"), Some("GET"));
    assert_eq!(f_str(p4, "http.host"), Some("example.com"));
    assert_eq!(f_str(p4, "http.request.uri"), Some("/index.html"));
}

#[test]
fn http3_control_stream_settings_frame() {
    let s = ConnSecrets::new();
    // Client-initiated unidirectional stream 2: type 0x00 (control) then
    // SETTINGS frame (type 0x4, empty payload for simplicity).
    let mut uni = vec![0x00u8];
    uni.extend_from_slice(&h3_frame(0x4, &[]));
    let pkt = s.client_1rtt(stream_frame(2, 0, &uni, false, false), 1);

    let cap = s.capture(vec![
        s.initial_frame(1, "h3.example"),
        s.server_handshake_frame(2),
        quic_frame(3, &pkt, true),
    ]);
    assert_invariants(&cap);
    let p3 = cap.frame(3).unwrap();
    assert!(p3.has_protocol("http3"));
    assert_eq!(f_u64(p3, "http3.frame_type"), Some(4));
    assert_eq!(f_u64(p3, "http3.frame_length"), Some(0));
}

#[test]
fn http3_partial_and_malformed_streams_do_not_panic_or_emit_bogus_layers() {
    let s = ConnSecrets::new();

    // Stream 0: HEADERS frame header declaring 100 bytes but only 2 present.
    let mut truncated = vec![0x01u8, 100];
    truncated.extend_from_slice(&[0x00, 0x00]);
    let pkt1 = s.client_1rtt(stream_frame(0, 0, &truncated, false, false), 1);

    // Stream 4: unknown frame type 0x21 on a bidi stream -> note, no panic.
    let bad = h3_frame(0x21, b"xyz");
    let pkt2 = s.client_1rtt(stream_frame(4, 0, &bad, true, false), 2);

    // Stream 8: HEADERS with garbage QPACK payload.
    let garbage = h3_frame(0x1, &[0xff, 0xff, 0xff]);
    let pkt3 = s.client_1rtt(stream_frame(8, 0, &garbage, true, false), 3);

    let cap = s.capture(vec![
        s.initial_frame(1, "h3.example"),
        s.server_handshake_frame(2),
        quic_frame(3, &pkt1, true),
        quic_frame(4, &pkt2, true),
        quic_frame(5, &pkt3, true),
    ]);
    assert_invariants(&cap);

    let p3 = cap.frame(3).unwrap();
    assert!(!p3.has_protocol("http3"), "incomplete frame not emitted");

    let p4 = cap.frame(4).unwrap();
    assert!(p4.has_protocol("http3"));
    assert_eq!(f_u64(p4, "http3.frame_type"), Some(0x21));
    assert!(p4.expert.iter().any(|e| e.message.contains("unknown frame type")));

    // Garbage QPACK block: layer emitted with frame type/length and a Note;
    // no http.* fields, no panic.
    let p5 = cap.frame(5).unwrap();
    assert!(p5.has_protocol("http3"));
    assert_eq!(f_u64(p5, "http3.frame_type"), Some(1));
    assert_eq!(f_u64(p5, "http3.frame_length"), Some(3));
    assert!(p5.fields("http.request.method").next().is_none());
    assert!(p5.expert.iter().any(|e| e.message.contains("QPACK")));
}

#[test]
fn http3_dynamic_table_over_qpack_encoder_stream() {
    let s = ConnSecrets::new();

    // Client QPACK encoder stream (uni stream 2): B.2 encoder instructions.
    let mut enc_stream = vec![0x02u8]; // stream type: QPACK encoder
    enc_stream.extend_from_slice(&hex_bytes(
        "3fbd01\
         c00f7777772e6578616d706c652e636f6d\
         c10c2f73616d706c652f70617468",
    ));
    let enc_pkt = s.client_1rtt(stream_frame(2, 0, &enc_stream, false, false), 1);

    // Request HEADERS on stream 0 using B.2's field section 0381 1011.
    let headers = h3_frame(0x1, &hex_bytes("03811011"));
    let req_pkt = s.client_1rtt(stream_frame(0, 0, &headers, true, false), 2);

    let cap = s.capture(vec![
        s.initial_frame(1, "h3.example"),
        s.server_handshake_frame(2),
        quic_frame(3, &enc_pkt, true),
        quic_frame(4, &req_pkt, true),
    ]);
    assert_invariants(&cap);

    let p4 = cap.frame(4).unwrap();
    assert!(p4.has_protocol("http3"));
    assert_eq!(f_u64(p4, "http3.frame_type"), Some(1));
    assert_eq!(f_str(p4, "http.host"), Some("www.example.com"));
    assert_eq!(f_str(p4, "http.request.uri"), Some("/sample/path"));
}

#[test]
fn http3_dissection_is_deterministic() {
    let build = || {
        let s = ConnSecrets::new();
        let mut req_block: Vec<u8> = vec![0x00, 0x00, 0xd1];
        req_block.push(0x50);
        req_block.push(11);
        req_block.extend_from_slice(b"example.com");
        req_block.push(0x51);
        req_block.push(11);
        req_block.extend_from_slice(b"/index.html");
        let headers = h3_frame(0x1, &req_block);
        let client_pkt = s.client_1rtt(stream_frame(0, 0, &headers, true, false), 1);
        s.capture(vec![
            s.initial_frame(1, "h3.example"),
            s.server_handshake_frame(2),
            quic_frame(3, &client_pkt, true),
        ])
    };
    let c1 = build();
    let c2 = build();
    assert_invariants(&c1);
    assert_invariants(&c2);
    assert_eq!(
        serde_json::to_string(&c1.frames).unwrap(),
        serde_json::to_string(&c2.frames).unwrap()
    );
}

#[test]
fn non_h3_alpn_skips_http3_parsing() {
    let s = ConnSecrets::new();
    let body = client_hello_body(&s.random, "doq.example", &["doq"]);
    let plain = crypto_frame(0, &hs_msg(1, &body));
    let init = protect_long(
        0,
        0x00000001,
        &s.cid_c,
        &s.cid_s,
        0,
        2,
        plain,
        &initial_keys(&s.cid_c, true),
    );
    let mut req_block: Vec<u8> = vec![0x00, 0x00, 0xd1];
    req_block.push(0x50);
    req_block.push(11);
    req_block.extend_from_slice(b"example.com");
    req_block.push(0x51);
    req_block.push(11);
    req_block.extend_from_slice(b"/index.html");
    let headers = h3_frame(0x1, &req_block);
    let client_pkt = s.client_1rtt(stream_frame(0, 0, &headers, true, false), 1);

    let cap = s.capture(vec![
        quic_frame(1, &init, true),
        s.server_handshake_frame(2),
        quic_frame(3, &client_pkt, true),
    ]);
    assert_invariants(&cap);
    let p3 = cap.frame(3).unwrap();
    assert!(p3.has_protocol("quic"));
    assert!(!p3.has_protocol("http3"));
}
