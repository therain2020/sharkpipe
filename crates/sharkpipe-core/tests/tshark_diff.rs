//! M24 differential testing harness: sharkpipe vs Wireshark's `tshark`.
//!
//! Gated behind the `SHARKPIPE_DIFF=1` environment variable and the presence of a
//! `tshark` binary (PATH, `TSHARK` env var, or the default Windows install path).
//! Without either the test prints a skip notice and returns Ok so CI never fails.
//!
//! The harness synthesises a deterministic pcapng corpus (eth/ARP/IPv4/TCP/UDP/
//! ICMP, DNS, HTTP/1, TLS 1.2+1.3, HTTP/2 h2c, QUIC Initial, FTP control,
//! SIP over UDP, DHCPv6 Solicit/Reply, RTP), dissects each file with
//! `sharkpipe_core::Capture` and with `tshark -T fields`, then compares the
//! values of a curated list of shared field names frame by frame.
//!
//! Run with:
//!   `tools/tshark_diff.ps1`
//! or:
//!   `$env:SHARKPIPE_DIFF = "1"; cargo test -p sharkpipe-core --test tshark_diff -- --nocapture`

use sharkpipe_core::bytes::{hex, internet_checksum};
use sharkpipe_core::capture::Capture;
use sharkpipe_core::pcap::write_pcapng;
use sharkpipe_core::types::{FieldValue, Packet, RawFrame};
use sharkpipe_tlsdecrypt::{hkdf_expand_label, hkdf_extract, AeadAlg, HashAlg};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Allowlist for documented, acceptable differences between sharkpipe and tshark.
/// `(sharkpipe field name, reason)` — keep this list minimal and justified.
const KNOWN_DIFFS: &[(&str, &str)] = &[
    (
        "http.request.uri",
        "Wireshark repeats the matching request's URI on the HTTP response frame; \
         sharkpipe attaches request fields only to the frame that completes the request \
         (pre-existing stream-event attribution, stream.rs/http.rs).",
    ),
    (
        "tls.handshake.version",
        "For ServerHello sharkpipe reports the negotiated version from supported_versions \
         (0x0304) whereas tshark reports the legacy_version field (0x0303); pre-existing \
         sharkpipe contract in tls.rs.",
    ),
    (
        "tls.handshake.supported_versions",
        "sharkpipe does not emit supported_versions for ServerHello (the chosen version goes \
         into tls.handshake.version); tshark records the extension value (0x0304) as \
         tls.handshake.extensions.supported_version. Pre-existing tls.rs behavior.",
    ),
];

// ---------------------------------------------------------------------------
// Raw frame / packet builders (adapted from l2_l4_tests.rs, stream_app_tests.rs)
// ---------------------------------------------------------------------------

const SYN: u8 = 0x02;
const FIN: u8 = 0x01;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];

fn frames_to_raw(frames: Vec<Vec<u8>>) -> Vec<RawFrame> {
    frames
        .into_iter()
        .enumerate()
        .map(|(i, data)| {
            let n = (i + 1) as u32;
            // 1 ms between frames starting at a fixed epoch: deterministic.
            let total_ns = 1_700_000_000u64 * 1_000_000_000 + n as u64 * 1_000_000;
            let len = data.len() as u32;
            RawFrame {
                number: n,
                ts_sec: (total_ns / 1_000_000_000) as i64,
                ts_nsec: (total_ns % 1_000_000_000) as u32,
                captured_len: len,
                original_len: len,
                link_type: 1,
                interface_id: 0,
                data,
            }
        })
        .collect()
}

fn eth_dir(src_mac: [u8; 6], dst_mac: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&dst_mac);
    v.extend_from_slice(&src_mac);
    v.extend_from_slice(&ethertype.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    eth_dir(SRC_MAC, DST_MAC, ethertype, payload)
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

fn udp_v4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(payload);
    let ck = checksum_v4(src, dst, 17, &v);
    v[6..8].copy_from_slice(&ck.to_be_bytes());
    v
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 20];
    v[0] = 0x45;
    let total = (20 + payload.len()) as u16;
    v[2..4].copy_from_slice(&total.to_be_bytes());
    v[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    v[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF set
    v[8] = 64;
    v[9] = proto;
    v[12..16].copy_from_slice(&src);
    v[16..20].copy_from_slice(&dst);
    let ck = internet_checksum(&v);
    v[10..12].copy_from_slice(&ck.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn icmp_echo(icmp_type: u8, ident: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(icmp_type);
    v.push(0); // code
    v.extend_from_slice(&[0, 0]); // checksum placeholder
    v.extend_from_slice(&ident.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(payload);
    let ck = internet_checksum(&v);
    v[2..4].copy_from_slice(&ck.to_be_bytes());
    v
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

fn tcp_frame(
    from_server: bool,
    sip: [u8; 4],
    dip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack_num: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let seg = tcp_v4(sip, dip, sport, dport, seq, ack_num, flags, payload);
    let ip = ipv4(sip, dip, 6, &seg);
    if from_server {
        eth_dir(DST_MAC, SRC_MAC, 0x0800, &ip)
    } else {
        eth(0x0800, &ip)
    }
}

fn udp_frame(sip: [u8; 4], dip: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let dgram = udp_v4(sip, dip, sport, dport, payload);
    eth(0x0800, &ipv4(sip, dip, 17, &dgram))
}

/// Builds a TCP conversation (client 10.0.0.1 -> server 10.0.0.2) with a
/// handshake so the flow's client direction is unambiguous.
struct Conn {
    cport: u16,
    sport: u16,
    cseq: u32,
    sseq: u32,
    frames: Vec<Vec<u8>>,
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
        let data = if from_server {
            tcp_frame(
                true,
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
            tcp_frame(
                false,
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
        self.frames.push(data);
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

    fn finish(mut self) -> Vec<Vec<u8>> {
        // Close with FIN/ACK both ways (keeps tshark's stream state tidy).
        let fseq = self.cseq;
        self.push(false, fseq, self.sseq, FIN | ACK, &[]);
        let sseq = self.sseq;
        self.push(true, sseq, fseq + 1, FIN | ACK, &[]);
        std::mem::take(&mut self.frames)
    }
}

// ---------------------------------------------------------------------------
// DNS / TLS / HTTP2 / QUIC builders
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
    let mut q = Vec::new();
    q.extend_from_slice(&dns_name(name));
    q.extend_from_slice(&1u16.to_be_bytes()); // A
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    q
}

fn dns_query_payload(id: u16, name: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: query, RD
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&dns_qname_only(name));
    p
}

fn dns_response_payload(id: u16, flags: u16, ancount: u16, name: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&flags.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&ancount.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&dns_qname_only(name));
    if ancount > 0 {
        p.push(0xc0); // name pointer to offset 12
        p.push(0x0c);
        p.extend_from_slice(&1u16.to_be_bytes()); // A
        p.extend_from_slice(&1u16.to_be_bytes()); // IN
        p.extend_from_slice(&300u32.to_be_bytes());
        p.extend_from_slice(&4u16.to_be_bytes());
        p.extend_from_slice(&[93, 184, 216, 34]);
    }
    p
}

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

fn tls_client_hello_body(
    random: &[u8; 32],
    sni: &str,
    alpn: &[&str],
    ciphers: &[u16],
    versions: &[u16],
    groups: &[u16],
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
    if !groups.is_empty() {
        let mut g = Vec::new();
        g.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for x in groups {
            g.extend_from_slice(&x.to_be_bytes());
        }
        add_ext(&mut exts, 0x000a, &g);
    }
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

fn tls_server_hello_body(random: &[u8; 32], suite: u16, version_ext: Option<u16>, alpn: Option<&str>) -> Vec<u8> {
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

fn hex_bytes(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(clean.len() % 2 == 0, "odd hex length");
    clean
        .chunks(2)
        .map(|c| {
            let hi = (c[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (c[1] as char).to_digit(16).expect("hex") as u8;
            (hi << 4) | lo
        })
        .collect()
}

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn h2_frame(ftype: u8, flags: u8, streamid: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    assert!(len <= 0xff_ffff);
    let mut v = vec![
        (len >> 16) as u8,
        (len >> 8) as u8,
        len as u8,
        ftype,
        flags,
        ((streamid >> 24) & 0x7f) as u8,
        (streamid >> 16) as u8,
        (streamid >> 8) as u8,
        streamid as u8,
    ];
    v.extend_from_slice(payload);
    v
}

// QUIC Initial packet protection helpers (RFC 9001 §5), mirroring quic_tests.rs.

const V1_SALT_HEX: &str = "38762cf7f55934b34d179ae6a4c80cadccbb7f0a";

struct QuicKeys {
    key: Vec<u8>,
    iv: [u8; 12],
    hp: Vec<u8>,
}

fn initial_keys(dcid: &[u8], client: bool) -> QuicKeys {
    let salt = hex_bytes(V1_SALT_HEX);
    let initial_secret = hkdf_extract(HashAlg::Sha256, &salt, dcid);
    let label = if client { "client in" } else { "server in" };
    let secret = hkdf_expand_label(HashAlg::Sha256, &initial_secret, label, &[], 32);
    let key = hkdf_expand_label(HashAlg::Sha256, &secret, "quic key", &[], 16);
    let iv_v = hkdf_expand_label(HashAlg::Sha256, &secret, "quic iv", &[], 12);
    let hp = hkdf_expand_label(HashAlg::Sha256, &secret, "quic hp", &[], 16);
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_v[..12]);
    QuicKeys { key, iv, hp }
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

fn quic_hp_mask(hp_key: &[u8], sample: &[u8]) -> [u8; 5] {
    let aes = sharkpipe_tlsdecrypt::aes::Aes::new(hp_key).expect("aes hp key");
    let mut b = [0u8; 16];
    b.copy_from_slice(&sample[..16]);
    let out = aes.encrypt_block(&b);
    let mut m = [0u8; 5];
    m.copy_from_slice(&out[..5]);
    m
}

/// Protect a long-header QUIC packet (Initial, pn_len=2) with AES-128-GCM.
fn protect_quic_initial(
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    pn_len: usize,
    mut plaintext: Vec<u8>,
    k: &QuicKeys,
) -> Vec<u8> {
    let min_plain = 4usize.saturating_sub(pn_len);
    while plaintext.len() < min_plain {
        plaintext.push(0x00);
    }
    let mut hdr = Vec::new();
    hdr.push(0xc0 | ((pn_len - 1) as u8)); // long header, Initial (type 0)
    hdr.extend_from_slice(&version.to_be_bytes());
    hdr.push(dcid.len() as u8);
    hdr.extend_from_slice(dcid);
    hdr.push(scid.len() as u8);
    hdr.extend_from_slice(scid);
    hdr.push(0x00); // empty token
    let length = pn_len + plaintext.len() + 16;
    hdr.extend_from_slice(&enc_varint(length as u64));
    let pn_offset = hdr.len();
    for i in 0..pn_len {
        hdr.push(((pn >> (8 * (pn_len - 1 - i))) & 0xff) as u8);
    }
    let mut nonce = k.iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }
    let ct = AeadAlg::Aes128Gcm.seal(&k.key, &nonce, &hdr, &plaintext);
    assert!(!ct.is_empty(), "quic seal failed");
    let sample_start = 4 - pn_len;
    let sample = &ct[sample_start..sample_start + 16];
    let mask = quic_hp_mask(&k.hp, sample);
    hdr[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        hdr[pn_offset + i] ^= mask[1 + i];
    }
    hdr.extend_from_slice(&ct);
    hdr
}

fn quic_crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut v = vec![0x06];
    v.extend_from_slice(&enc_varint(offset));
    v.extend_from_slice(&enc_varint(data.len() as u64));
    v.extend_from_slice(data);
    v
}

// ---------------------------------------------------------------------------
// Corpus scenarios
// ---------------------------------------------------------------------------

fn scenario_l2_l4() -> Vec<RawFrame> {
    let mut fs: Vec<Vec<u8>> = Vec::new();
    // ARP request / reply.
    fs.push(eth(
        0x0806,
        &arp_packet(1, SRC_MAC, [192, 168, 1, 10], [0u8; 6], [192, 168, 1, 1]),
    ));
    fs.push(eth_dir(
        DST_MAC,
        SRC_MAC,
        0x0806,
        &arp_packet(2, DST_MAC, [192, 168, 1, 1], SRC_MAC, [192, 168, 1, 10]),
    ));

    // TCP handshake + data both directions: 192.168.1.10:40000 -> 192.168.1.20:50000.
    let sip = [192, 168, 1, 10];
    let dip = [192, 168, 1, 20];
    fs.push(tcp_frame(false, sip, dip, 40000, 50000, 100, 0, SYN, &[]));
    fs.push(tcp_frame(true, dip, sip, 50000, 40000, 200, 101, SYN | ACK, &[]));
    fs.push(tcp_frame(false, sip, dip, 40000, 50000, 101, 201, ACK, &[]));
    fs.push(tcp_frame(
        false,
        sip,
        dip,
        40000,
        50000,
        101,
        201,
        PSH | ACK,
        b"hello world",
    ));
    fs.push(tcp_frame(
        true,
        dip,
        sip,
        50000,
        40000,
        201,
        112,
        PSH | ACK,
        b"world hello",
    ));

    // UDP (plain, unknown port).
    fs.push(udp_frame([10, 0, 0, 5], [10, 0, 0, 6], 40000, 50000, b"abcd"));

    // ICMP echo request / reply.
    fs.push(eth(
        0x0800,
        &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1, &icmp_echo(8, 0x0001, 1, b"abcd")),
    ));
    fs.push(eth_dir(
        DST_MAC,
        SRC_MAC,
        0x0800,
        &ipv4([10, 0, 0, 2], [10, 0, 0, 1], 1, &icmp_echo(0, 0x0001, 1, b"abcd")),
    ));

    frames_to_raw(fs)
}

fn scenario_dns() -> Vec<RawFrame> {
    let client = [10, 0, 0, 5];
    let server = [8, 8, 8, 8];
    let mut fs = Vec::new();
    // Query 1: example.com A IN.
    fs.push(udp_frame(client, server, 51234, 53, &dns_query_payload(0x1a2b, "example.com")));
    // Response 1: A 93.184.216.34.
    fs.push(udp_frame(
        server,
        client,
        53,
        51234,
        &dns_response_payload(0x1a2b, 0x8180, 1, "example.com"),
    ));
    // Query 2 + NXDOMAIN response.
    fs.push(udp_frame(client, server, 51235, 53, &dns_query_payload(0x1a2c, "missing.example")));
    fs.push(udp_frame(
        server,
        client,
        53,
        51235,
        &dns_response_payload(0x1a2c, 0x8183, 0, "missing.example"),
    ));
    frames_to_raw(fs)
}

fn scenario_http1() -> Vec<RawFrame> {
    let mut c = Conn::new(40001, 80);
    c.c2s(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test/1.0\r\n\r\n");
    c.s2c(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello");
    frames_to_raw(c.finish())
}

fn scenario_tls() -> Vec<RawFrame> {
    let mut frames = Vec::new();
    // Connection A: TLS 1.3 ClientHello (SNI/ALPN/supported_versions) + ServerHello.
    let mut a = Conn::new(50001, 443);
    let random_a: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(1));
    let body_a = tls_client_hello_body(
        &random_a,
        "example.com",
        &["h2", "http/1.1"],
        &[0x1301, 0x1302, 0xc02f],
        &[0x0304],
        &[0x001d, 0x0017],
    );
    a.c2s(&record(22, 0x0303, &hs_msg(1, &body_a)));
    let srandom_a = [0x77u8; 32];
    let sh_a = tls_server_hello_body(&srandom_a, 0x1301, Some(0x0304), Some("h2"));
    a.s2c(&record(22, 0x0303, &hs_msg(2, &sh_a)));
    frames.extend(a.finish());

    // Connection B: TLS 1.2 ClientHello (no supported_versions extension).
    let mut b = Conn::new(50002, 443);
    let random_b: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(9));
    let body_b = tls_client_hello_body(
        &random_b,
        "tls12.example.com",
        &["http/1.1"],
        &[0xc02f, 0xc030, 0x002f],
        &[],
        &[0x001d, 0x0017],
    );
    b.c2s(&record(22, 0x0303, &hs_msg(1, &body_b)));
    frames.extend(b.finish());

    frames_to_raw(frames)
}

fn scenario_http2() -> Vec<RawFrame> {
    let mut c = Conn::new(50123, 8080);
    c.c2s(PREFACE);
    c.c2s(&h2_frame(0x4, 0x0, 0, &hex_bytes("0004 0000 ffff")));
    // HEADERS (huffman request from RFC 7541 C.4.1: GET http://www.example.com/).
    c.c2s(&h2_frame(
        0x1,
        0x5,
        1,
        &hex_bytes("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"),
    ));
    // Response HEADERS: :status 200, content-type: text/plain.
    c.s2c(&h2_frame(0x1, 0x4, 1, &hex_bytes("885f 0a74 6578 742f 706c 6169 6e")));
    // Response DATA: "hello" (END_STREAM).
    c.s2c(&h2_frame(0x0, 0x1, 1, b"hello"));
    frames_to_raw(c.finish())
}

fn scenario_quic() -> Vec<RawFrame> {
    let dcid = hex_bytes("1122334455667788");
    let scid = hex_bytes("99aabbccddeeff00");
    let server_scid = hex_bytes("b1b2b3b4b5b6b7b8");
    let random: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));

    // Client Initial carrying a TLS ClientHello (SNI/ALPN/supported_versions).
    let ch_body = tls_client_hello_body(
        &random,
        "quic.example.com",
        &["h3"],
        &[0x1301, 0x1302],
        &[0x0304],
        &[0x001d, 0x0017],
    );
    let mut plain = quic_crypto_frame(0, &hs_msg(1, &ch_body));
    // PAD the Initial packet to a realistic size with PADDING frames (0x00).
    while plain.len() < 1100 {
        plain.push(0x00);
    }
    let client_pkt = protect_quic_initial(0x00000001, &dcid, &scid, 0, 2, plain, &initial_keys(&dcid, true));

    // Server Initial: DCID = client's SCID, SCID = server's chosen SCID, keys derived
    // from the client's original DCID ("server in" label).
    let srandom = [0x99u8; 32];
    let sh_body = tls_server_hello_body(&srandom, 0x1301, Some(0x0304), None);
    let srv_plain = quic_crypto_frame(0, &hs_msg(2, &sh_body));
    let server_pkt =
        protect_quic_initial(0x00000001, &scid, &server_scid, 0, 2, srv_plain, &initial_keys(&dcid, false));

    let mut fs = Vec::new();
    fs.push(udp_frame([10, 0, 0, 1], [10, 0, 0, 2], 50000, 443, &client_pkt));
    fs.push(udp_frame([10, 0, 0, 2], [10, 0, 0, 1], 443, 50000, &server_pkt));
    frames_to_raw(fs)
}

/// FTP control channel (TCP port 21): USER/PASS commands + 331/230 replies,
/// then RETR + 150/226. No `220 ` banner: stream.rs's SMTP sniffer claims
/// flows whose first server line starts with `220 ` before the port-21 FTP
/// branch runs, and a multi-line `220-` banner is parsed differently by tshark
/// (only the first line's text lands in `ftp.response.arg`). Skipping the
/// banner keeps every line single-line so both engines agree exactly.
fn scenario_ftp() -> Vec<RawFrame> {
    let mut c = Conn::new(40012, 21);
    c.c2s(b"USER anonymous\r\n");
    c.s2c(b"331 Password required\r\n");
    c.c2s(b"PASS secret\r\n");
    c.s2c(b"230 Logged in\r\n");
    c.c2s(b"RETR report.txt\r\n");
    c.s2c(b"150 Opening data connection\r\n");
    c.s2c(b"226 Transfer complete\r\n");
    frames_to_raw(c.finish())
}

fn sip_invite_payload() -> Vec<u8> {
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

fn sip_ok_payload() -> Vec<u8> {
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

fn scenario_sip() -> Vec<RawFrame> {
    let mut fs = Vec::new();
    fs.push(udp_frame(CLIENT_IP, SERVER_IP, 5060, 5060, &sip_invite_payload()));
    fs.push(udp_frame(SERVER_IP, CLIENT_IP, 5060, 5060, &sip_ok_payload()));
    frames_to_raw(fs)
}

fn dhcpv6_opt(code: u16, value: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&code.to_be_bytes());
    v.extend_from_slice(&(value.len() as u16).to_be_bytes());
    v.extend_from_slice(value);
    v
}

/// Solicit (msgtype 1): option 1 client-id (DUID-LL 00030001aabb) + option 6 ORO.
fn dhcpv6_solicit_payload() -> Vec<u8> {
    let mut v = vec![1, 0x01, 0x02, 0x03];
    v.extend_from_slice(&dhcpv6_opt(1, &[0x00, 0x03, 0x00, 0x01, 0xaa, 0xbb]));
    v.extend_from_slice(&dhcpv6_opt(6, &[0x00, 0x17, 0x00, 0x18]));
    v
}

/// Reply (msgtype 7): option 1 client-id + option 3 IA_NA. Deliberately omits
/// option 2 (server-id): tshark merges every DUID option into a single
/// `dhcpv6.duid.bytes` list while sharkpipe splits client/server ids into
/// `dhcpv6.client_id` / `dhcpv6.server_id`, so a frame carrying both would not
/// be field-comparable without a whitelist.
fn dhcpv6_reply_payload() -> Vec<u8> {
    let mut v = vec![7, 0x01, 0x02, 0x03];
    v.extend_from_slice(&dhcpv6_opt(1, &[0x00, 0x03, 0x00, 0x01, 0xaa, 0xbb]));
    v.extend_from_slice(&dhcpv6_opt(3, &[0u8; 12]));
    v
}

fn scenario_dhcpv6() -> Vec<RawFrame> {
    let mut fs = Vec::new();
    fs.push(udp_frame(CLIENT_IP, SERVER_IP, 546, 547, &dhcpv6_solicit_payload()));
    fs.push(udp_frame(SERVER_IP, CLIENT_IP, 547, 546, &dhcpv6_reply_payload()));
    frames_to_raw(fs)
}

fn rtp_payload(marker: bool, ptype: u8, seq: u16, ts: u32, ssrc: u32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(0x80); // version 2, no padding/extension/CSRC
    v.push(((if marker { 1 } else { 0 }) << 7) | (ptype & 0x7f));
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(&ts.to_be_bytes());
    v.extend_from_slice(&ssrc.to_be_bytes());
    v.extend_from_slice(data);
    v
}

/// RTP on even high ports (5000 -> 5002). tshark only decodes this with the
/// `rtp.heuristic_rtp` preference enabled (see `tshark_fields`).
fn scenario_rtp() -> Vec<RawFrame> {
    let mut fs = Vec::new();
    fs.push(udp_frame(
        CLIENT_IP,
        SERVER_IP,
        5000,
        5002,
        &rtp_payload(false, 96, 1, 0x0002_7100, 0x1122_3344, &[0xff; 4]),
    ));
    fs.push(udp_frame(
        CLIENT_IP,
        SERVER_IP,
        5000,
        5002,
        &rtp_payload(true, 96, 2, 0x0002_7100 + 160, 0x1122_3344, &[0xaa, 0xbb]),
    ));
    frames_to_raw(fs)
}

fn corpus() -> Vec<(&'static str, Vec<RawFrame>)> {
    vec![
        ("l2_l4", scenario_l2_l4()),
        ("dns", scenario_dns()),
        ("http1", scenario_http1()),
        ("tls", scenario_tls()),
        ("http2", scenario_http2()),
        ("quic", scenario_quic()),
        ("ftp", scenario_ftp()),
        ("sip", scenario_sip()),
        ("dhcpv6", scenario_dhcpv6()),
        ("rtp", scenario_rtp()),
    ]
}

// ---------------------------------------------------------------------------
// Field comparison table
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ItemKind {
    Str,
    Int,
    Bool,
    Mac,
    Ip,
    HexStr,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// Single-valued field.
    Scalar(ItemKind),
    /// Multiple occurrences, each field occurrence is one item.
    List(ItemKind),
    /// sharkpipe emits one comma-separated string; tshark emits one occurrence per item.
    Csv(ItemKind),
    /// Single value taken verbatim: never split on tshark's `;` occurrence
    /// aggregator. Needed for fields whose own value may contain semicolons
    /// (e.g. SIP `From: <sip:a@b>;tag=abc`).
    Raw(ItemKind),
}

struct Cmp {
    /// sharkpipe field name.
    sp: &'static str,
    /// tshark field name (== sp unless renamed).
    ts: &'static str,
    kind: Kind,
}

use ItemKind::*;
use Kind::*;

const COMPARE: &[Cmp] = &[
    // Ethernet / ARP / IPv4
    Cmp { sp: "eth.src", ts: "eth.src", kind: Scalar(Mac) },
    Cmp { sp: "eth.dst", ts: "eth.dst", kind: Scalar(Mac) },
    Cmp { sp: "eth.type", ts: "eth.type", kind: Scalar(Int) },
    Cmp { sp: "arp.opcode", ts: "arp.opcode", kind: Scalar(Int) },
    Cmp { sp: "arp.src.hw_mac", ts: "arp.src.hw_mac", kind: Scalar(Mac) },
    Cmp { sp: "arp.dst.hw_mac", ts: "arp.dst.hw_mac", kind: Scalar(Mac) },
    Cmp { sp: "arp.src.proto_ipv4", ts: "arp.src.proto_ipv4", kind: Scalar(Ip) },
    Cmp { sp: "arp.dst.proto_ipv4", ts: "arp.dst.proto_ipv4", kind: Scalar(Ip) },
    Cmp { sp: "ip.version", ts: "ip.version", kind: Scalar(Int) },
    Cmp { sp: "ip.hdr_len", ts: "ip.hdr_len", kind: Scalar(Int) },
    Cmp { sp: "ip.len", ts: "ip.len", kind: Scalar(Int) },
    Cmp { sp: "ip.id", ts: "ip.id", kind: Scalar(Int) },
    Cmp { sp: "ip.flags.df", ts: "ip.flags.df", kind: Scalar(Bool) },
    Cmp { sp: "ip.flags.mf", ts: "ip.flags.mf", kind: Scalar(Bool) },
    Cmp { sp: "ip.frag_offset", ts: "ip.frag_offset", kind: Scalar(Int) },
    Cmp { sp: "ip.ttl", ts: "ip.ttl", kind: Scalar(Int) },
    Cmp { sp: "ip.proto", ts: "ip.proto", kind: Scalar(Int) },
    Cmp { sp: "ip.src", ts: "ip.src", kind: Scalar(Ip) },
    Cmp { sp: "ip.dst", ts: "ip.dst", kind: Scalar(Ip) },
    Cmp { sp: "ip.checksum.status", ts: "ip.checksum.status", kind: Scalar(Int) },
    // TCP
    Cmp { sp: "tcp.srcport", ts: "tcp.srcport", kind: Scalar(Int) },
    Cmp { sp: "tcp.dstport", ts: "tcp.dstport", kind: Scalar(Int) },
    Cmp { sp: "tcp.seq", ts: "tcp.seq_raw", kind: Scalar(Int) },
    Cmp { sp: "tcp.ack", ts: "tcp.ack_raw", kind: Scalar(Int) },
    Cmp { sp: "tcp.hdr_len", ts: "tcp.hdr_len", kind: Scalar(Int) },
    Cmp { sp: "tcp.flags", ts: "tcp.flags", kind: Scalar(Int) },
    Cmp { sp: "tcp.flags.syn", ts: "tcp.flags.syn", kind: Scalar(Bool) },
    Cmp { sp: "tcp.flags.ack", ts: "tcp.flags.ack", kind: Scalar(Bool) },
    Cmp { sp: "tcp.flags.fin", ts: "tcp.flags.fin", kind: Scalar(Bool) },
    // tshark 5.x names: reset / push (sharkpipe: rst / psh).
    Cmp { sp: "tcp.flags.rst", ts: "tcp.flags.reset", kind: Scalar(Bool) },
    Cmp { sp: "tcp.flags.psh", ts: "tcp.flags.push", kind: Scalar(Bool) },
    Cmp { sp: "tcp.flags.urg", ts: "tcp.flags.urg", kind: Scalar(Bool) },
    Cmp { sp: "tcp.flags.ece", ts: "tcp.flags.ece", kind: Scalar(Bool) },
    Cmp { sp: "tcp.flags.cwr", ts: "tcp.flags.cwr", kind: Scalar(Bool) },
    Cmp { sp: "tcp.window_size_value", ts: "tcp.window_size_value", kind: Scalar(Int) },
    Cmp { sp: "tcp.checksum.status", ts: "tcp.checksum.status", kind: Scalar(Int) },
    Cmp { sp: "tcp.len", ts: "tcp.len", kind: Scalar(Int) },
    Cmp { sp: "tcp.stream", ts: "tcp.stream", kind: Scalar(Int) },
    // UDP / ICMP
    Cmp { sp: "udp.srcport", ts: "udp.srcport", kind: Scalar(Int) },
    Cmp { sp: "udp.dstport", ts: "udp.dstport", kind: Scalar(Int) },
    Cmp { sp: "udp.length", ts: "udp.length", kind: Scalar(Int) },
    Cmp { sp: "udp.checksum.status", ts: "udp.checksum.status", kind: Scalar(Int) },
    Cmp { sp: "udp.stream", ts: "udp.stream", kind: Scalar(Int) },
    Cmp { sp: "icmp.type", ts: "icmp.type", kind: Scalar(Int) },
    Cmp { sp: "icmp.code", ts: "icmp.code", kind: Scalar(Int) },
    Cmp { sp: "icmp.ident", ts: "icmp.ident", kind: Scalar(Int) },
    Cmp { sp: "icmp.seq", ts: "icmp.seq", kind: Scalar(Int) },
    // DNS
    Cmp { sp: "dns.id", ts: "dns.id", kind: Scalar(Int) },
    Cmp { sp: "dns.flags.response", ts: "dns.flags.response", kind: Scalar(Bool) },
    Cmp { sp: "dns.flags.opcode", ts: "dns.flags.opcode", kind: Scalar(Int) },
    Cmp { sp: "dns.flags.rcode", ts: "dns.flags.rcode", kind: Scalar(Int) },
    Cmp { sp: "dns.count.queries", ts: "dns.count.queries", kind: Scalar(Int) },
    Cmp { sp: "dns.count.answers", ts: "dns.count.answers", kind: Scalar(Int) },
    Cmp { sp: "dns.qry.name", ts: "dns.qry.name", kind: Scalar(Str) },
    Cmp { sp: "dns.qry.type", ts: "dns.qry.type", kind: Scalar(Int) },
    Cmp { sp: "dns.qry.class", ts: "dns.qry.class", kind: Scalar(Int) },
    Cmp { sp: "dns.a", ts: "dns.a", kind: Scalar(Ip) },
    // TLS
    Cmp { sp: "tls.record.content_type", ts: "tls.record.content_type", kind: Scalar(Int) },
    Cmp { sp: "tls.record.version", ts: "tls.record.version", kind: Scalar(Int) },
    Cmp { sp: "tls.record.length", ts: "tls.record.length", kind: Scalar(Int) },
    Cmp { sp: "tls.handshake.type", ts: "tls.handshake.type", kind: List(Int) },
    Cmp { sp: "tls.handshake.version", ts: "tls.handshake.version", kind: Scalar(Int) },
    Cmp {
        sp: "tls.handshake.extensions_server_name",
        ts: "tls.handshake.extensions_server_name",
        kind: Scalar(Str),
    },
    Cmp {
        sp: "tls.handshake.alpn.protocols",
        ts: "tls.handshake.extensions_alpn_str",
        kind: Csv(Str),
    },
    Cmp {
        sp: "tls.handshake.supported_versions",
        ts: "tls.handshake.extensions.supported_version",
        kind: Csv(Int),
    },
    Cmp { sp: "tls.handshake.ciphersuite", ts: "tls.handshake.ciphersuite", kind: List(Int) },
    Cmp { sp: "tls.handshake.ja3", ts: "tls.handshake.ja3", kind: Scalar(HexStr) },
    // HTTP/1
    Cmp { sp: "http.request.method", ts: "http.request.method", kind: Scalar(Str) },
    Cmp { sp: "http.request.uri", ts: "http.request.uri", kind: Scalar(Str) },
    Cmp { sp: "http.request.version", ts: "http.request.version", kind: Scalar(Str) },
    Cmp { sp: "http.host", ts: "http.host", kind: Scalar(Str) },
    Cmp { sp: "http.user_agent", ts: "http.user_agent", kind: Scalar(Str) },
    Cmp { sp: "http.content_length", ts: "http.content_length", kind: Scalar(Int) },
    Cmp { sp: "http.response.code", ts: "http.response.code", kind: Scalar(Int) },
    Cmp { sp: "http.response.phrase", ts: "http.response.phrase", kind: Scalar(Str) },
    Cmp { sp: "http.server", ts: "http.server", kind: Scalar(Str) },
    Cmp { sp: "http.content_type", ts: "http.content_type", kind: Scalar(Str) },
    // HTTP/2 (h2c)
    Cmp { sp: "http2.type", ts: "http2.type", kind: Scalar(Int) },
    Cmp { sp: "http2.flags", ts: "http2.flags", kind: Scalar(Int) },
    Cmp { sp: "http2.streamid", ts: "http2.streamid", kind: Scalar(Int) },
    Cmp { sp: "http2.length", ts: "http2.length", kind: Scalar(Int) },
    Cmp { sp: "http2.headers.method", ts: "http2.headers.method", kind: Scalar(Str) },
    Cmp { sp: "http2.headers.path", ts: "http2.headers.path", kind: Scalar(Str) },
    Cmp { sp: "http2.headers.scheme", ts: "http2.headers.scheme", kind: Scalar(Str) },
    Cmp { sp: "http2.headers.authority", ts: "http2.headers.authority", kind: Scalar(Str) },
    Cmp { sp: "http2.headers.status", ts: "http2.headers.status", kind: Scalar(Str) },
    // tshark has no generic `http2.data.len` (DATA payload length is `http2.length`)
    // nor `http2.settings.value` (one field per setting id) — covered via
    // `http2.length` / `http2.settings.id` respectively.
    Cmp { sp: "http2.settings.id", ts: "http2.settings.id", kind: Scalar(Int) },
    // QUIC
    // tshark 5.x spells it `quic.header_form`.
    Cmp { sp: "quic.header.form", ts: "quic.header_form", kind: Scalar(Int) },
    Cmp { sp: "quic.version", ts: "quic.version", kind: Scalar(Int) },
    Cmp { sp: "quic.long.packet_type", ts: "quic.long.packet_type", kind: Scalar(Int) },
    Cmp { sp: "quic.dcid", ts: "quic.dcid", kind: Scalar(HexStr) },
    Cmp { sp: "quic.scid", ts: "quic.scid", kind: Scalar(HexStr) },
    Cmp { sp: "quic.token_length", ts: "quic.token_length", kind: Scalar(Int) },
    Cmp { sp: "quic.packet_number", ts: "quic.packet_number", kind: Scalar(Int) },
    Cmp { sp: "quic.connection.number", ts: "quic.connection.number", kind: Scalar(Int) },
    // FTP (control channel, TCP 21)
    Cmp { sp: "ftp.request.command", ts: "ftp.request.command", kind: Scalar(Str) },
    Cmp { sp: "ftp.request.arg", ts: "ftp.request.arg", kind: Scalar(Str) },
    Cmp { sp: "ftp.response.code", ts: "ftp.response.code", kind: Scalar(Int) },
    Cmp { sp: "ftp.response.arg", ts: "ftp.response.arg", kind: Scalar(Str) },
    // SIP (UDP 5060); tshark uses upper-case header-named fields.
    Cmp { sp: "sip.method", ts: "sip.Method", kind: Scalar(Str) },
    Cmp { sp: "sip.request_uri", ts: "sip.r-uri", kind: Scalar(Str) },
    Cmp { sp: "sip.response_code", ts: "sip.Status-Code", kind: Scalar(Int) },
    Cmp { sp: "sip.from", ts: "sip.From", kind: Raw(Str) },
    Cmp { sp: "sip.to", ts: "sip.To", kind: Raw(Str) },
    Cmp { sp: "sip.call_id", ts: "sip.Call-ID", kind: Scalar(Str) },
    Cmp { sp: "sip.cseq", ts: "sip.CSeq", kind: Scalar(Str) },
    // DHCPv6 (UDP 546/547): tshark spells transaction id `xid` (0x-prefixed
    // hex, compared as HexStr), option code `option.type`, and client DUID
    // `duid.bytes`.
    Cmp { sp: "dhcpv6.msgtype", ts: "dhcpv6.msgtype", kind: Scalar(Int) },
    Cmp { sp: "dhcpv6.transaction_id", ts: "dhcpv6.xid", kind: Scalar(HexStr) },
    Cmp { sp: "dhcpv6.option.code", ts: "dhcpv6.option.type", kind: List(Int) },
    Cmp { sp: "dhcpv6.client_id", ts: "dhcpv6.duid.bytes", kind: Scalar(HexStr) },
    // RTP (heuristic, even UDP ports)
    Cmp { sp: "rtp.version", ts: "rtp.version", kind: Scalar(Int) },
    Cmp { sp: "rtp.marker", ts: "rtp.marker", kind: Scalar(Bool) },
    Cmp { sp: "rtp.p_type", ts: "rtp.p_type", kind: Scalar(Int) },
    Cmp { sp: "rtp.seq", ts: "rtp.seq", kind: Scalar(Int) },
    Cmp { sp: "rtp.timestamp", ts: "rtp.timestamp", kind: Scalar(Int) },
    Cmp { sp: "rtp.ssrc", ts: "rtp.ssrc", kind: Scalar(Int) },
];

// ---------------------------------------------------------------------------
// Canonicalisation helpers
// ---------------------------------------------------------------------------

fn parse_num(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit()) {
            return u64::from_str_radix(rest, 16).ok();
        }
    }
    if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
        return t.parse::<u64>().ok();
    }
    // Fallback: embedded "0x...." token, e.g. "TLS 1.2 (0x0303)".
    if let Some(pos) = t.find("0x").or_else(|| t.find("0X")) {
        let hexpart: String = t[pos + 2..]
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if !hexpart.is_empty() {
            return u64::from_str_radix(&hexpart, 16).ok();
        }
    }
    None
}

fn norm_item(raw: &str, kind: ItemKind) -> String {
    let t = raw.trim();
    match kind {
        Str => t.to_string(),
        Ip | Mac => t.to_ascii_lowercase(),
        HexStr => {
            let s = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
            s.chars()
                .filter(|c| c.is_ascii_hexdigit())
                .map(|c| c.to_ascii_lowercase())
                .collect()
        }
        Bool => match t.to_ascii_lowercase().as_str() {
            "1" | "true" => "1".to_string(),
            "0" | "false" => "0".to_string(),
            other => other.to_string(),
        },
        Int => match parse_num(t) {
            Some(n) => n.to_string(),
            None => t.to_ascii_lowercase(),
        },
    }
}

fn field_value_to_string(v: &FieldValue) -> String {
    match v {
        FieldValue::Bool(b) => {
            if *b {
                "1".to_string()
            } else {
                "0".to_string()
            }
        }
        FieldValue::U64(x) => x.to_string(),
        FieldValue::I64(x) => x.to_string(),
        FieldValue::Float(f) => format!("{}", f),
        FieldValue::Str(s) => s.clone(),
        FieldValue::Bytes(b) => format!("0x{}", hex(b)),
    }
}

fn sp_items(pkt: &Packet, cmp: &Cmp) -> Vec<String> {
    let mut items = Vec::new();
    for f in pkt.fields(cmp.sp) {
        let raw = field_value_to_string(&f.value);
        match cmp.kind {
            Scalar(k) | List(k) | Raw(k) => items.push(norm_item(&raw, k)),
            Csv(k) => {
                for part in raw.split(',') {
                    let p = part.trim();
                    if !p.is_empty() {
                        items.push(norm_item(p, k));
                    }
                }
            }
        }
    }
    items.sort();
    items
}

fn ts_items(raw: &str, cmp: &Cmp) -> Vec<String> {
    let mut items = Vec::new();
    if let Raw(k) = cmp.kind {
        let t = raw.trim();
        if !t.is_empty() {
            items.push(norm_item(t, k));
        }
        return items;
    }
    for part in raw.split(';') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        match cmp.kind {
            Scalar(k) | List(k) | Csv(k) => items.push(norm_item(p, k)),
            Raw(_) => unreachable!(),
        }
    }
    items.sort();
    items
}

// ---------------------------------------------------------------------------
// tshark plumbing
// ---------------------------------------------------------------------------

fn find_tshark() -> Option<PathBuf> {
    if let Some(v) = std::env::var_os("TSHARK") {
        let p = PathBuf::from(v);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            for exe in ["tshark.exe", "tshark"] {
                let cand = dir.join(exe);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    #[cfg(windows)]
    for cand in [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    ] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn run_tshark(tshark: &Path, args: &[String]) -> std::process::Output {
    let mut cmd = Command::new(tshark);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn tshark ({}): {}", tshark.display(), e))
}

fn tshark_version(tshark: &Path) -> String {
    let out = run_tshark(tshark, &["-v".to_string()]);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("unknown")
        .trim()
        .to_string()
}

fn tshark_supported_fields(tshark: &Path) -> HashSet<String> {
    let out = run_tshark(tshark, &["-G".to_string(), "fields".to_string()]);
    let mut set = HashSet::new();
    if !out.status.success() {
        return set;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        // Line format: `F\t<label>\t<abbrev>\t<type>\t...`
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 4 && cols[0] == "F" {
            set.insert(cols[2].to_string());
        }
    }
    set
}

fn tshark_fields(
    tshark: &Path,
    file: &Path,
    cmps: &[&Cmp],
) -> Result<Vec<(u32, Vec<String>)>, String> {
    let mut args: Vec<String> = vec![
        "-r".to_string(),
        file.display().to_string(),
        "-T".to_string(),
        "fields".to_string(),
        "-E".to_string(),
        "separator=/t".to_string(),
        "-E".to_string(),
        "occurrence=a".to_string(),
        "-E".to_string(),
        "aggregator=;".to_string(),
        "-n".to_string(),
        // Wireshark leaves IPv4/TCP/UDP checksum validation off by default;
        // turn it on so our checksum.status fields are actually compared.
        "-o".to_string(),
        "ip.check_checksum:TRUE".to_string(),
        "-o".to_string(),
        "tcp.check_checksum:TRUE".to_string(),
        "-o".to_string(),
        "udp.check_checksum:TRUE".to_string(),
        // Wireshark's RTP-over-UDP heuristic is off by default in tshark;
        // without it the rtp scenario decodes as plain `data`.
        "-o".to_string(),
        "rtp.heuristic_rtp:TRUE".to_string(),
        "-e".to_string(),
        "frame.number".to_string(),
    ];
    for c in cmps {
        args.push("-e".to_string());
        args.push(c.ts.to_string());
    }
    let out = run_tshark(tshark, &args);
    if !out.status.success() {
        return Err(format!(
            "tshark failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let parts: Vec<String> = line.split('\t').map(|s| s.to_string()).collect();
        let Some(num) = parts.first().and_then(|s| s.trim().parse::<u32>().ok()) else {
            continue;
        };
        rows.push((num, parts[1..].to_vec()));
    }
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Test
// ---------------------------------------------------------------------------

#[test]
fn tshark_differential_parity() {
    if std::env::var("SHARKPIPE_DIFF").ok().as_deref() != Some("1") {
        println!("skipped (set SHARKPIPE_DIFF=1 to run)");
        return;
    }
    let Some(tshark) = find_tshark() else {
        println!("skipped (tshark not found)");
        return;
    };
    println!("tshark: {} ({})", tshark_version(&tshark), tshark.display());

    let supported = tshark_supported_fields(&tshark);
    assert!(
        !supported.is_empty(),
        "`tshark -G fields` produced no fields; cannot verify field names"
    );

    let cmps: Vec<&Cmp> = COMPARE.iter().filter(|c| supported.contains(c.ts)).collect();
    let unsupported: Vec<&str> = COMPARE
        .iter()
        .filter(|c| !supported.contains(c.ts))
        .map(|c| c.ts)
        .collect();
    if !unsupported.is_empty() {
        println!(
            "note: {} field(s) not known to this tshark version, skipped: {}",
            unsupported.len(),
            unsupported.join(", ")
        );
    }
    println!("comparing {} shared field names", cmps.len());

    let dir = std::env::temp_dir().join(format!("sharkpipe_diff_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp corpus dir");

    let scenarios = corpus();
    let mut total_frames = 0usize;
    let mut total_checks = 0usize;
    let mut total_matched = 0usize;
    let mut unknown_mismatches: Vec<String> = Vec::new();
    let mut known_mismatches: Vec<String> = Vec::new();
    let mut fields_checked: BTreeSet<&str> = BTreeSet::new();
    let mut scenario_stats: Vec<(String, usize, usize, usize)> = Vec::new();

    for (name, frames) in &scenarios {
        let bytes = write_pcapng(frames);
        let path = dir.join(format!("{}.pcapng", name));
        std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("write corpus {}: {}", name, e));

        let cap = Capture::from_file(&path)
            .unwrap_or_else(|e| panic!("sharkpipe failed to open corpus {}: {}", name, e));
        assert!(
            cap.invariants.ok,
            "invariants failed on corpus {}: {:#?}",
            name,
            cap.invariants.checks.iter().filter(|c| !c.ok).collect::<Vec<_>>()
        );

        let rows = tshark_fields(&tshark, &path, &cmps)
            .unwrap_or_else(|e| panic!("corpus {}: {}", name, e));
        let row_map: HashMap<u32, Vec<String>> = rows.into_iter().collect();

        let mut s_checks = 0usize;
        let mut s_matched = 0usize;
        for pkt in &cap.frames {
            total_frames += 1;
            let Some(row) = row_map.get(&pkt.meta.number) else {
                unknown_mismatches.push(format!(
                    "[{}] frame {}: tshark produced no output row",
                    name, pkt.meta.number
                ));
                continue;
            };
            for (idx, cmp) in cmps.iter().enumerate() {
                let ts_raw = row.get(idx).map(|s| s.as_str()).unwrap_or("");
                if ts_raw.trim().is_empty() {
                    // tshark did not emit this field on this frame: nothing to compare.
                    continue;
                }
                let ts_vals = ts_items(ts_raw, cmp);
                if ts_vals.is_empty() {
                    continue;
                }
                let sp_vals = sp_items(pkt, cmp);
                total_checks += 1;
                s_checks += 1;
                fields_checked.insert(cmp.sp);
                if sp_vals == ts_vals {
                    total_matched += 1;
                    s_matched += 1;
                    continue;
                }
                let msg = format!(
                    "[{}] frame {} field {}: sharkpipe={:?} tshark={:?} (raw tshark {:?})",
                    name, pkt.meta.number, cmp.sp, sp_vals, ts_vals, ts_raw
                );
                if KNOWN_DIFFS.iter().any(|(f, _)| *f == cmp.sp) {
                    known_mismatches.push(msg);
                } else {
                    unknown_mismatches.push(msg);
                }
            }
        }
        println!(
            "scenario {:8} frames={} comparisons={} matched={}",
            name,
            cap.frames.len(),
            s_checks,
            s_matched
        );
        scenario_stats.push((name.to_string(), cap.frames.len(), s_checks, s_matched));
    }

    println!(
        "totals: scenarios={} frames={} field checks={} matched={} known-diffs={} unexplained={} distinct fields={}",
        scenario_stats.len(),
        total_frames,
        total_checks,
        total_matched,
        known_mismatches.len(),
        unknown_mismatches.len(),
        fields_checked.len()
    );
    if !known_mismatches.is_empty() {
        println!("allowlisted differences ({}):", known_mismatches.len());
        for m in known_mismatches.iter().take(20) {
            println!("  {}", m);
        }
    }
    if !unknown_mismatches.is_empty() {
        println!("UNEXPLAINED differences ({}):", unknown_mismatches.len());
        for m in unknown_mismatches.iter().take(200) {
            println!("  {}", m);
        }
    } else {
        let _ = std::fs::remove_dir_all(&dir);
    }

    assert!(
        total_checks > 100,
        "differential harness compared too few field values ({}); tshark field names may have drifted",
        total_checks
    );
    assert!(
        unknown_mismatches.is_empty(),
        "tshark differential mismatches: {} unexplained ({} allowlisted) out of {} field comparisons; corpus kept at {}",
        unknown_mismatches.len(),
        known_mismatches.len(),
        total_checks,
        dir.display()
    );
}
