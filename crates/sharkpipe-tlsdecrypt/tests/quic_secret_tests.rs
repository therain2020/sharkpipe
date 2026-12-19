//! QUIC key-schedule helpers (M40): `CLIENT_EARLY_TRAFFIC_SECRET` keylog
//! parsing and the RFC 9001 §6.1 key-update derivation ("quic ku").
//! Expected values were computed offline with Node's `crypto` module
//! (HMAC-SHA256/384 based HKDF-Expand-Label).

use sharkpipe_tlsdecrypt::{hkdf_expand_label, quic_ku_secret, HashAlg, KeyLog};

/// Deterministic repeat helper: hex encoding of `byte` repeated `n` times.
fn rep_hex(byte: u8, n: usize) -> String {
    format!("{:02x}", byte).repeat(n)
}

#[test]
fn keylog_parses_client_early_traffic_secret() {
    let random = rep_hex(0xab, 32);
    let early = rep_hex(0x5a, 32);
    let c_hs = rep_hex(0x11, 32);
    let s_hs = rep_hex(0x22, 32);
    let c_app = rep_hex(0x33, 32);
    let s_app = rep_hex(0x44, 32);
    let text = format!(
        "# comment line\n\
         CLIENT_EARLY_TRAFFIC_SECRET {} {}\n\
         CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        random, early, random, c_hs, random, s_hs, random, c_app, random, s_app
    );
    let log = KeyLog::parse(&text);
    let rnd = vec![0xabu8; 32];
    let e = log.get(&rnd).expect("entry for client_random");
    assert_eq!(
        e.client_early_traffic_secret.as_deref(),
        Some(vec![0x5au8; 32].as_slice())
    );
    assert_eq!(
        e.client_handshake_secret.as_deref(),
        Some(vec![0x11u8; 32].as_slice())
    );
    assert_eq!(
        e.server_handshake_secret.as_deref(),
        Some(vec![0x22u8; 32].as_slice())
    );
    assert_eq!(
        e.client_traffic_secret_0.as_deref(),
        Some(vec![0x33u8; 32].as_slice())
    );
    assert_eq!(
        e.server_traffic_secret_0.as_deref(),
        Some(vec![0x44u8; 32].as_slice())
    );
}

#[test]
fn quic_ku_secret_sha256_vector() {
    let secret = vec![0x33u8; 32];
    let next = quic_ku_secret(HashAlg::Sha256, &secret);
    assert_eq!(next.len(), 32);
    assert_eq!(
        next,
        vec![
            0xed, 0x48, 0x17, 0x12, 0xdd, 0xb9, 0x2a, 0x3a, 0x73, 0xe8, 0xb2, 0x07, 0xd0, 0xc0,
            0x60, 0x0e, 0x32, 0x51, 0x9e, 0x4a, 0x9b, 0xcd, 0x0b, 0x87, 0xff, 0x9f, 0x23, 0x52,
            0x78, 0x72, 0x11, 0x11,
        ]
    );

    // Keys derived from the updated secret with the standard v1 labels.
    let key = hkdf_expand_label(HashAlg::Sha256, &next, "quic key", &[], 16);
    assert_eq!(
        key,
        vec![
            0xc5, 0xd6, 0x32, 0xd6, 0x7f, 0x02, 0x9d, 0x6c, 0x4c, 0x10, 0xc7, 0x5c, 0x43, 0x16,
            0x52, 0x13,
        ]
    );
    let iv = hkdf_expand_label(HashAlg::Sha256, &next, "quic iv", &[], 12);
    assert_eq!(
        iv,
        vec![0x9b, 0xd9, 0xbc, 0xb7, 0x6c, 0xda, 0x86, 0x53, 0xed, 0xa9, 0xa4, 0xea]
    );
}

#[test]
fn quic_ku_secret_sha384_vector() {
    let secret = vec![0x44u8; 48];
    let next = quic_ku_secret(HashAlg::Sha384, &secret);
    assert_eq!(next.len(), 48);
    let expected: Vec<u8> = [
        "db 02 56 91 5f 90 4b f7 23 ce b2 f3 2d 38 60 29",
        "e5 87 92 90 62 66 8f d6 0d db 21 6f 04 1a 38 b1",
        "a5 49 36 45 f3 fd 7a e1 aa 43 1d 7b 2b ba 0c 83",
    ]
    .join(" ")
    .split_whitespace()
    .map(|b| u8::from_str_radix(b, 16).unwrap())
    .collect();
    assert_eq!(next, expected);
}

#[test]
fn quic_ku_secret_chains_are_deterministic() {
    let s0 = vec![0x33u8; 32];
    let s1 = quic_ku_secret(HashAlg::Sha256, &s0);
    let s2 = quic_ku_secret(HashAlg::Sha256, &s1);
    assert_ne!(s0, s1);
    assert_ne!(s1, s2);
    assert_eq!(s2, quic_ku_secret(HashAlg::Sha256, &s1));
}
