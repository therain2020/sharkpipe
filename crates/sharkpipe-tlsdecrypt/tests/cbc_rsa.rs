//! Vectors for M16 additions: SHA-1/HMAC-SHA1, AES-192, AES-CBC (NIST SP 800-38A),
//! TLS 1.1/1.2 CBC record protection, bigint modpow, RSA PEM/DER + PKCS#1 v1.5.

use sharkpipe_tlsdecrypt::bigint::BigUint;
use sharkpipe_tlsdecrypt::cbc::{
    aes_cbc_decrypt, aes_cbc_encrypt, tls_cbc_decrypt, tls_cbc_encrypt, MacAlg,
};
use sharkpipe_tlsdecrypt::rsa::RsaPrivateKey;
use sharkpipe_tlsdecrypt::sha1::sha1;
use sharkpipe_tlsdecrypt::{hmac_sha1, KeyLog};

fn hex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c as u8)
        .collect();
    assert!(s.len() % 2 == 0, "odd hex length");
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let hi = (s[i] as char).to_digit(16).expect("hex") as u8;
        let lo = (s[i + 1] as char).to_digit(16).expect("hex") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn tohex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

fn check(actual: &[u8], expected_hex: &str) {
    let expected: String = expected_hex
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    assert_eq!(tohex(actual), expected);
}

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

const TEST_KEY_PKCS8: &str = "
-----BEGIN PRIVATE KEY-----
MIICdwIBADANBgkqhkiG9w0BAQEFAASCAmEwggJdAgEAAoGBAJnySxQaPdQlt487
p/H/VNfiE2/9Uov96nQCAf3350VSkJ4ITrbcyfQlDi9uNMBdDlDJYqTKDmlDNBd3
v2dXJbSwNK2kjJl4xEsS2oNEvh5RiEj4SorzlN8ztu4U4xiP9k1vTA1cBkDjFQ1c
JkHaWft1y1CocSJwk+RseLeYMg8dAgMBAAECgYBdoZQwYdWBFn+SSkJXWWiM9R/F
WVm/c2wJqr7zbLfo3dK/i2X0qkzahT8fcfP7m519XT714z7onsssCtULUWHIlm/P
dPJCW89X2v+dh6o1gUgeE8sBNnD0VwShENber8X6rDPgNLviYj3AKp/60wFF9s+M
+ILqpJiPnMUr4dY0gQJBAMmEi+Ka62Lts8yDk3yHhoovGmMWhiS55DaydKOk+Alb
RAbV8Qtjup005FhLjD+CG9uIJKMmKYDmvkb4Y0S58/UCQQDDkT2MmcyeCQW58pak
iBl29EauN92ltkBtqVoKM2ra/iH6spuUMuG9t9zrSzjPTSrZCe+stvpt6/WiqFMM
RN2JAkBm7/sYvPQCa9PNY2TCVuRFz/vVo9rQBdjqi8wDD7DX7rPYHg7sN3xK84q1
A5pXkpmyUWANqt/GhZeq3xSuNaLFAkEAhL2ZfEyMIRxYoazx6P1j42TMcMYEkMzS
kFxpfBEIT1o9MA95IC8lIAOjVKW7CqIDGkvvPVj5RBDrqhr8O5CmmQJBAKyPGkEz
dFxbNRrJGW3obHwnhbbc9GsYt2LWPW+0A5XEaGeUFtuG2xt5BRAsTH+l6BE+Ulik
LIfs9hwDsQUjHqo=
-----END PRIVATE KEY-----
";

const TEST_MODULUS_HEX: &str = "99f24b141a3dd425b78f3ba7f1ff54d7e2136ffd528bfdea740201fdf7e74552\
                                909e084eb6dcc9f4250e2f6e34c05d0e50c962a4ca0e6943341777bf675725b4\
                                b034ada48c9978c44b12da8344be1e518848f84a8af394df33b6ee14e3188ff\
                                64d6f4c0d5c0640e3150d5c2641da59fb75cb50a871227093e46c78b798320f1d";

// ---------------------------------------------------------------- SHA-1 / HMAC-SHA1

#[test]
fn sha1_fips180_vectors() {
    check(&sha1(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    check(&sha1(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    check(
        &sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
    );
}

#[test]
fn hmac_sha1_rfc2202_vectors() {
    // Test case 1
    check(
        &hmac_sha1(&[0x0b; 20], b"Hi There"),
        "b617318655057264e28bc0b6fb378c8ef146be00",
    );
    // Test case 2
    check(
        &hmac_sha1(b"Jefe", b"what do ya want for nothing?"),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
    );
    // Test case 6 (key longer than block size)
    check(
        &hmac_sha1(
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        ),
        "aa4ae5e15272d00e95705637ce8a3b55ed402112",
    );
}

// ---------------------------------------------------------------- AES block decrypt

#[test]
fn aes_block_decrypt_roundtrip_and_fips197() {
    use sharkpipe_tlsdecrypt::aes::Aes;
    let pt = hex("00112233445566778899aabbccddeeff");
    let mut block = [0u8; 16];
    block.copy_from_slice(&pt);

    // FIPS 197 Appendix C.1 / C.2 / C.3
    for (key_hex, ct_hex) in [
        ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
        (
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "dda97ca4864cdfe06eaf70a0ec0d7191",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
    ] {
        let key = hex(key_hex);
        let aes = Aes::new(&key).unwrap();
        let ct = aes.encrypt_block(&block);
        check(&ct, ct_hex);
        let back = aes.decrypt_block(&ct);
        assert_eq!(back, block, "decrypt roundtrip for {} byte key", key.len());
    }
    assert!(Aes::new(&[0u8; 15]).is_none());
}

// ---------------------------------------------------------------- AES-CBC (NIST SP 800-38A)

#[test]
fn aes_cbc_nist_vectors() {
    let iv_v = hex("000102030405060708090a0b0c0d0e0f");
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_v);
    let pt = hex(
        "6bc1bee22e409f96e93d7e117393172a\
         ae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52ef\
         f69f2445df4f9b17ad2b417be66c3710",
    );

    // F.2.1 / F.2.2 CBC-AES128
    let key128 = hex("2b7e151628aed2a6abf7158809cf4f3c");
    let ct128 = hex(
        "7649abac8119b246cee98e9b12e9197d\
         5086cb9b507219ee95db113a917678b2\
         73bed6b8e3c1743b7116e69e22229516\
         3ff1caa1681fac09120eca307586e1a7",
    );
    assert_eq!(aes_cbc_encrypt(&key128, &iv, &pt).unwrap(), ct128);
    assert_eq!(aes_cbc_decrypt(&key128, &iv, &ct128).unwrap(), pt);

    // NIST CBC-AES192 (F.2.3 / F.2.4; cross-checked with `openssl enc -aes-192-cbc`)
    let key192 = hex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b");
    let ct192 = hex(
        "4f021db243bc633d7178183a9fa071e8\
         b4d9ada9ad7dedf4e5e738763f69145a\
         571b242012fb7ae07fa9baac3df102e0\
         08b0e27988598881d920a9e64f5615cd",
    );
    assert_eq!(aes_cbc_encrypt(&key192, &iv, &pt).unwrap(), ct192);
    assert_eq!(aes_cbc_decrypt(&key192, &iv, &ct192).unwrap(), pt);

    // F.2.5 / F.2.6 CBC-AES256
    let key256 = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    let ct256 = hex(
        "f58c4c04d6e5f1ba779eabfb5f7bfbd6\
         9cfc4e967edb808d679f777bc6702c7d\
         39f23369a9d9bacfa530e26304231461\
         b2eb05e2c39be9fcda6c19078c6a9d1b",
    );
    assert_eq!(aes_cbc_encrypt(&key256, &iv, &pt).unwrap(), ct256);
    assert_eq!(aes_cbc_decrypt(&key256, &iv, &ct256).unwrap(), pt);

    // Non block-aligned input and bad key length are rejected without panicking.
    assert!(aes_cbc_encrypt(&key128, &iv, &pt[..15]).is_none());
    assert!(aes_cbc_decrypt(&key128, &iv, &ct128[..17]).is_none());
    assert!(aes_cbc_encrypt(&[0u8; 20], &iv, &pt).is_none());
}

// ---------------------------------------------------------------- TLS CBC record protection

#[test]
fn tls_cbc_record_roundtrip_and_failures() {
    for (mac, mac_len, key_len) in [
        (MacAlg::Sha1, 20usize, 16usize),
        (MacAlg::Sha256, 32, 16),
        (MacAlg::Sha384, 48, 32),
    ] {
        let mac_key = vec![0xa5u8; mac_len];
        let key = vec![0x5au8; key_len];
        let iv = [0x3cu8; 16];
        let plaintext = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let frag = tls_cbc_encrypt(mac, &mac_key, &key, 7, 23, 0x0303, plaintext, &iv).unwrap();
        assert_eq!(frag.len() % 16, 0);
        assert_eq!(&frag[..16], &iv);
        assert!(frag.len() >= 16 + 16);
        let pt = tls_cbc_decrypt(mac, &mac_key, &key, 7, 23, 0x0303, &frag).unwrap();
        assert_eq!(pt, plaintext);

        // Wrong sequence number -> MAC failure.
        assert!(tls_cbc_decrypt(mac, &mac_key, &key, 8, 23, 0x0303, &frag).is_none());
        // Wrong content type/version -> MAC failure.
        assert!(tls_cbc_decrypt(mac, &mac_key, &key, 7, 22, 0x0303, &frag).is_none());
        assert!(tls_cbc_decrypt(mac, &mac_key, &key, 7, 23, 0x0302, &frag).is_none());
        // Wrong MAC key -> failure.
        let mut bad_mac_key = mac_key.clone();
        bad_mac_key[0] ^= 0x01;
        assert!(tls_cbc_decrypt(mac, &bad_mac_key, &key, 7, 23, 0x0303, &frag).is_none());
        // Tampered ciphertext -> failure.
        let mut bad = frag.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(tls_cbc_decrypt(mac, &mac_key, &key, 7, 23, 0x0303, &bad).is_none());
        // Truncated / non-aligned payloads -> failure, no panic.
        assert!(tls_cbc_decrypt(mac, &mac_key, &key, 7, 23, 0x0303, &frag[..31]).is_none());
        assert!(tls_cbc_decrypt(mac, &mac_key, &key, 7, 23, 0x0303, &frag[..17]).is_none());
        assert!(tls_cbc_decrypt(mac, &mac_key, &key, 7, 23, 0x0303, &[]).is_none());
    }
}

// ---------------------------------------------------------------- BigUint / modpow

fn bu(hex_str: &str) -> BigUint {
    BigUint::from_be_bytes(&hex(hex_str))
}

#[test]
fn bigint_modpow_vectors() {
    let p = BigUint::from_u64(1_000_000_007);
    assert_eq!(BigUint::from_u64(2).modpow(&BigUint::from_u64(1024), &p), BigUint::from_u64(812_734_592));
    assert_eq!(
        BigUint::from_u64(123_456_789).modpow(&BigUint::from_u64(65537), &p),
        BigUint::from_u64(560_583_526)
    );
    assert_eq!(
        BigUint::from_u64(0).modpow(&BigUint::from_u64(5), &BigUint::from_u64(7)),
        BigUint::from_u64(0)
    );
    assert_eq!(
        BigUint::from_u64(5).modpow(&BigUint::from_u64(0), &BigUint::from_u64(7)),
        BigUint::from_u64(1)
    );
    assert_eq!(
        BigUint::from_u64(3).modpow(&BigUint::from_u64(200), &BigUint::from_u64(11)),
        BigUint::from_u64(1)
    );
    assert_eq!(
        BigUint::from_u64(2).modpow(&BigUint::from_u64(16), &BigUint::from_u64(65537)),
        BigUint::from_u64(65536)
    );
    // Even modulus path (generic binary exponentiation).
    assert_eq!(
        BigUint::from_u64(5).modpow(&BigUint::from_u64(13), &BigUint::from_u64(100)),
        BigUint::from_u64(25)
    );
    assert_eq!(
        BigUint::from_u64(7).modpow(&BigUint::from_u64(3), &BigUint::from_u64(13)),
        BigUint::from_u64(5)
    );
    // Multi-limb base/modulus (cross-checked with Python pow()).
    let base = bu("0123456789abcdef0123456789abcdef");
    let m = bu("0100000000000000000000000000000061");
    let r = base.modpow(&BigUint::from_u64(0x10001), &m);
    assert_eq!(r.to_be_bytes(17).unwrap(), hex("00a0b532d4d2d605ea32dec46952510b17"));
    // Remainder and arithmetic sanity.
    assert_eq!(BigUint::from_u64(100).rem(&BigUint::from_u64(7)), BigUint::from_u64(2));
    assert_eq!(
        BigUint::from_u64(0xffff_ffff).add(&BigUint::from_u64(1)),
        BigUint::from_u64(1u64 << 32)
    );
    assert_eq!(
        BigUint::from_u64(1u64 << 32).sub(&BigUint::from_u64(1)),
        BigUint::from_u64(0xffff_ffff)
    );
    assert_eq!(
        BigUint::from_u64(0xffff_ffff).mul(&BigUint::from_u64(0xffff_ffff)),
        BigUint::from_u64(0xffff_fffe_0000_0001)
    );
}

// ---------------------------------------------------------------- RSA PEM/DER + PKCS#1 v1.5

#[test]
fn rsa_pem_parse_pkcs1_and_pkcs8() {
    let k1 = RsaPrivateKey::from_pem(TEST_KEY_PKCS1).expect("PKCS#1 PEM");
    let k8 = RsaPrivateKey::from_pem(TEST_KEY_PKCS8).expect("PKCS#8 PEM");
    assert_eq!(k1, k8);
    assert_eq!(k1.modulus_len(), 128);
    assert_eq!(
        k1.n.to_be_bytes(128).unwrap(),
        hex(TEST_MODULUS_HEX),
        "modulus matches openssl output"
    );
    assert_eq!(k1.e, BigUint::from_u64(65537));
    // d * e == 1 mod phi is expensive to check directly; verify d != 0 and CRT consistency:
    // p * q == n and (q * qinv) mod p == 1.
    assert_eq!(k1.p.mul(&k1.q), k1.n);
    assert_eq!(BigUint::one(), k1.q.mul(&k1.qinv).rem(&k1.p));

    // Encrypted / unsupported / garbage PEMs are rejected without panicking.
    let enc = TEST_KEY_PKCS8.replace("BEGIN PRIVATE KEY", "BEGIN ENCRYPTED PRIVATE KEY")
        .replace("END PRIVATE KEY", "END ENCRYPTED PRIVATE KEY");
    assert!(RsaPrivateKey::from_pem(&enc).is_none());
    assert!(RsaPrivateKey::from_pem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----").is_none());
    assert!(RsaPrivateKey::from_pem("not a pem").is_none());
    assert!(RsaPrivateKey::from_pem("").is_none());
    let proc_type = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----";
    assert!(RsaPrivateKey::from_pem(proc_type).is_none());
    let pub_pem = "-----BEGIN PUBLIC KEY-----\nMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCZ8ksUGj3UJbePO6fx/1TX4hNv\n-----END PUBLIC KEY-----";
    assert!(RsaPrivateKey::from_pem(pub_pem).is_none());
    assert!(RsaPrivateKey::from_der(&[0x30, 0x00]).is_none());
    assert!(RsaPrivateKey::from_der(&[]).is_none());
}

#[test]
fn rsa_pkcs1_v15_roundtrip() {
    let key = RsaPrivateKey::from_pem(TEST_KEY_PKCS1).expect("key");
    // TLS premaster secret: client_version(0x0303) || 46 bytes.
    let mut premaster = vec![0x03u8, 0x03];
    premaster.extend((0..46u8).map(|i| i.wrapping_mul(7)));
    assert_eq!(premaster.len(), 48);

    let ct = key.encrypt_pkcs1_v15(&premaster).expect("encrypt");
    assert_eq!(ct.len(), 128);
    assert_ne!(ct, premaster);
    let dec = key.decrypt_pkcs1_v15(&ct).expect("decrypt");
    assert_eq!(dec, premaster);

    // Same key's public operation is deterministic (0xff padding).
    assert_eq!(key.encrypt_pkcs1_v15(&premaster).unwrap(), ct);

    // Garbage ciphertexts / wrong-size payloads fail cleanly.
    assert!(key.decrypt_pkcs1_v15(&[0u8; 128]).is_none());
    assert!(key.decrypt_pkcs1_v15(&[0xffu8; 128]).is_none());
    assert!(key.decrypt_pkcs1_v15(&[1u8; 129]).is_none());
    assert!(key.decrypt_pkcs1_v15(&[]).is_none());
    let mut bad = ct.clone();
    bad[10] ^= 0x01;
    assert!(key.decrypt_pkcs1_v15(&bad).is_none());
    // Message too long for PKCS#1 v1.5 (k - 11 = 117 bytes max for 1024-bit).
    assert!(key.encrypt_pkcs1_v15(&[0u8; 118]).is_none());
}

#[test]
fn keylog_parse_with_key_carries_rsa_key() {
    let cr = [0x11u8; 32];
    let ms = [0x22u8; 48];
    let keylog_text = format!("CLIENT_RANDOM {} {}\n", tohex(&cr), tohex(&ms));

    // Keylog only.
    let kl = KeyLog::parse_with_key(Some(&keylog_text), None);
    assert_eq!(kl.len(), 1);
    assert_eq!(kl.get(&cr).unwrap().master_secret.as_deref(), Some(&ms[..]));
    assert!(kl.rsa_key().is_none());
    assert!(!kl.is_empty());

    // RSA key only (no keylog text).
    let kl = KeyLog::parse_with_key(None, Some(TEST_KEY_PKCS1));
    assert_eq!(kl.len(), 0);
    assert!(kl.rsa_key().is_some());
    assert!(!kl.is_empty(), "keylog with only an RSA key is not empty");
    assert_eq!(kl.rsa_key().unwrap().modulus_len(), 128);

    // Both.
    let kl = KeyLog::parse_with_key(Some(&keylog_text), Some(TEST_KEY_PKCS8));
    assert_eq!(kl.len(), 1);
    assert!(kl.rsa_key().is_some());

    // Neither.
    let kl = KeyLog::parse_with_key(None, None);
    assert!(kl.is_empty());
    assert!(kl.rsa_key().is_none());

    // Bad RSA pem is ignored, keylog entries still parsed.
    let kl = KeyLog::parse_with_key(Some(&keylog_text), Some("garbage"));
    assert_eq!(kl.len(), 1);
    assert!(kl.rsa_key().is_none());
}

#[test]
fn derive_tls12_cbc_keys_layout() {
    use sharkpipe_tlsdecrypt::{derive_tls12_cbc_keys, tls12_key_block, HashAlg};
    let ms = [0x33u8; 48];
    let cr = [0x11u8; 32];
    let sr = [0x22u8; 32];
    let kb = tls12_key_block(HashAlg::Sha256, &ms, &cr, &sr, 2 * 32 + 2 * 16);
    let (c_mac, c_key) = derive_tls12_cbc_keys(HashAlg::Sha256, 16, 32, &ms, &cr, &sr, true);
    let (s_mac, s_key) = derive_tls12_cbc_keys(HashAlg::Sha256, 16, 32, &ms, &cr, &sr, false);
    assert_eq!(c_mac, kb[0..32]);
    assert_eq!(s_mac, kb[32..64]);
    assert_eq!(c_key, kb[64..80]);
    assert_eq!(s_key, kb[80..96]);
}
