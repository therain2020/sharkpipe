//! Official test vectors: FIPS 180-4, RFC 4231, RFC 5869, NIST/McGrew-Viega GCM,
//! RFC 8439, RFC 8448, and NSS/BouncyCastle TLS 1.2 PRF vectors.

use sharkpipe_tlsdecrypt::*;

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

fn rep(byte: u8, n: usize) -> Vec<u8> {
    vec![byte; n]
}

// ---------------------------------------------------------------- SHA-2

#[test]
fn sha256_fips180_4() {
    check(&sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check(&sha256(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check(
        &sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    );
}

#[test]
fn sha384_fips180_4() {
    check(
        &sha384(b"abc"),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
         8086072ba1e7cc2358baeca134c825a7",
    );
    // Cross-checked against .NET System.Security.Cryptography.SHA384
    check(
        &sha384(b""),
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da\
         274edebfe76f65fbd51ad2f14898b95b",
    );
}

// ---------------------------------------------------------------- HMAC (RFC 4231)

#[test]
fn hmac_rfc4231_cases_1_to_4() {
    // Case 1
    let key = rep(0x0b, 20);
    let data = b"Hi There";
    check(
        &hmac(HashAlg::Sha256, &key, data),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    );
    check(
        &hmac(HashAlg::Sha384, &key, data),
        "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
         faea9ea9076ede7f4af152e8b2fa9cb6",
    );

    // Case 2
    check(
        &hmac(HashAlg::Sha256, b"Jefe", b"what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    );
    check(
        &hmac(HashAlg::Sha384, b"Jefe", b"what do ya want for nothing?"),
        "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
         8e2240ca5e69e2c78b3239ecfab21649",
    );

    // Case 3
    let key = rep(0xaa, 20);
    let data = rep(0xdd, 50);
    check(
        &hmac(HashAlg::Sha256, &key, &data),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
    );
    check(
        &hmac(HashAlg::Sha384, &key, &data),
        "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b\
         2a5ab39dc13814b94e3ab6e101a34f27",
    );

    // Case 4
    let key = hex("0102030405060708090a0b0c0d0e0f10111213141516171819");
    let data = rep(0xcd, 50);
    check(
        &hmac(HashAlg::Sha256, &key, &data),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    );
    check(
        &hmac(HashAlg::Sha384, &key, &data),
        "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e\
         6801dd23c4a7d679ccf8a386c674cffb",
    );
}

// ---------------------------------------------------------------- HKDF (RFC 5869)

#[test]
fn hkdf_rfc5869_sha256() {
    // Test Case 1
    let ikm = rep(0x0b, 22);
    let ikm_22 = ikm.clone();
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let prk = hkdf_extract(HashAlg::Sha256, &salt, &ikm);
    check(
        &prk,
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
    );
    let okm = hkdf_expand(HashAlg::Sha256, &prk, &info, 42);
    check(
        &okm,
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
         34007208d5b887185865",
    );

    // Test Case 2
    let ikm: Vec<u8> = (0u8..80).collect();
    let salt: Vec<u8> = (0x60u8..0xb0).collect();
    let info: Vec<u8> = (0xb0u8..=0xff).collect();
    let prk = hkdf_extract(HashAlg::Sha256, &salt, &ikm);
    check(
        &prk,
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
    );
    let okm = hkdf_expand(HashAlg::Sha256, &prk, &info, 82);
    check(
        &okm,
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
         59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
         cc30c58179ec3e87c14c01d5c1f3434f1d87",
    );

    // Test Case 3 (zero-length salt and info)
    let prk = hkdf_extract(HashAlg::Sha256, &[], &ikm_22);
    check(
        &prk,
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
    );
    let okm = hkdf_expand(HashAlg::Sha256, &prk, &[], 42);
    check(
        &okm,
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
         9d201395faa4b61a96c8",
    );
}

#[test]
fn hkdf_sha384_cross_checked_with_dotnet() {
    // Same inputs as RFC 5869 TC1; expected values computed with an independent
    // .NET HMACSHA384-based HKDF implementation.
    let ikm = rep(0x0b, 22);
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let prk = hkdf_extract(HashAlg::Sha384, &salt, &ikm);
    check(
        &prk,
        "704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8de\
         c70ee9a7e1f3e293ef68eceb072a5ade",
    );
    let okm = hkdf_expand(HashAlg::Sha384, &prk, &info, 42);
    check(
        &okm,
        "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f7\
         48b6457763e4f0204fc5",
    );
}

// ---------------------------------------------------------------- AES-GCM (NIST / McGrew-Viega)

fn gcm_check(key_hex: &str, nonce_hex: &str, aad_hex: &str, pt_hex: &str, out_hex: &str) {
    let key = hex(key_hex);
    let nonce_v = hex(nonce_hex);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_v);
    let aad = hex(aad_hex);
    let pt = hex(pt_hex);
    let expected = hex(out_hex);
    let alg = if key.len() == 16 {
        AeadAlg::Aes128Gcm
    } else {
        AeadAlg::Aes256Gcm
    };
    let sealed = alg.seal(&key, &nonce, &aad, &pt);
    assert_eq!(tohex(&sealed), tohex(&expected));
    assert_eq!(sealed.len(), pt.len() + 16);
    let opened = alg.open(&key, &nonce, &aad, &sealed).expect("open must succeed");
    assert_eq!(opened, pt);

    // Tampered tag must fail.
    let mut bad = sealed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(alg.open(&key, &nonce, &aad, &bad).is_none());
}

#[test]
fn aes_gcm_nist_test_cases() {
    // Test Case 1: AES-128, empty plaintext -> tag only
    gcm_check(
        "00000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "",
        "58e2fccefa7e3061367f1d57a4e7455a",
    );
    // Test Case 2: AES-128, one block, no AAD
    gcm_check(
        "00000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
    );
    // Test Case 3: AES-128, 64-byte plaintext, no AAD
    gcm_check(
        "feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "",
        "d9313225f88406e5a55909c5aff5269a\
         86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525\
         b16aedf5aa0de657ba637b391aafd255",
        "42831ec2217774244b7221b784d0d49c\
         e3aa212f2c02a4e035c17e2329aca12e\
         21d514b25466931c7d8f6a5aac84aa05\
         1ba30b396a0aac973d58e091473f5985\
         4d5c2af327cd64a62cf35abd2ba6fab4",
    );
    // Test Case 4: AES-128, 60-byte plaintext, 20-byte AAD
    gcm_check(
        "feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "d9313225f88406e5a55909c5aff5269a\
         86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525\
         b16aedf5aa0de657ba637b39",
        "42831ec2217774244b7221b784d0d49c\
         e3aa212f2c02a4e035c17e2329aca12e\
         21d514b25466931c7d8f6a5aac84aa05\
         1ba30b396a0aac973d58e091\
         5bc94fbc3221a5db94fae95ae7121a47",
    );
    // Test Case 13: AES-256, empty plaintext
    gcm_check(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "",
        "530f8afbc74536b9a963b4f1c4cb738b",
    );
    // Test Case 14: AES-256, one block, no AAD
    gcm_check(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
    );
    // Test Case 15: AES-256, 64-byte plaintext, no AAD
    gcm_check(
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "",
        "d9313225f88406e5a55909c5aff5269a\
         86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525\
         b16aedf5aa0de657ba637b391aafd255",
        "522dc1f099567d07f47f37a32a84427d\
         643a8cdcbfe5c0c97598a2bd2555d1aa\
         8cb08e48590dbb3da7b08b1056828838\
         c5f61e6393ba7a0abcc9f662898015ad\
         b094dac5d93471bdec1a502270e3cc6c",
    );
    // Test Case 16: AES-256, 60-byte plaintext, 20-byte AAD
    gcm_check(
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "d9313225f88406e5a55909c5aff5269a\
         86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525\
         b16aedf5aa0de657ba637b39",
        "522dc1f099567d07f47f37a32a84427d\
         643a8cdcbfe5c0c97598a2bd2555d1aa\
         8cb08e48590dbb3da7b08b1056828838\
         c5f61e6393ba7a0abcc9f662\
         76fc6ece0f4e1768cddf8853bb2d551b",
    );
}

#[test]
fn aes_block_fips197() {
    // FIPS 197 Appendix B (AES-128)
    let aes = sharkpipe_tlsdecrypt::aes::Aes::new(&hex("2b7e151628aed2a6abf7158809cf4f3c")).unwrap();
    let pt = hex("3243f6a8885a308d313198a2e0370734");
    let mut block = [0u8; 16];
    block.copy_from_slice(&pt);
    let ct = aes.encrypt_block(&block);
    check(&ct, "3925841d02dc09fbdc118597196a0b32");

    // FIPS 197 Appendix C.3 (AES-256)
    let aes = sharkpipe_tlsdecrypt::aes::Aes::new(&hex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    ))
    .unwrap();
    let pt = hex("00112233445566778899aabbccddeeff");
    let mut block = [0u8; 16];
    block.copy_from_slice(&pt);
    let ct = aes.encrypt_block(&block);
    check(&ct, "8ea2b7ca516745bfeafc49904b496089");
}

// ---------------------------------------------------------------- RFC 8439 ChaCha20 / Poly1305

#[test]
fn chacha20_block_rfc8439_2_3_2() {
    let key_v = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_v);
    let nonce_v = hex("000000090000004a00000000");
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_v);
    let block = sharkpipe_tlsdecrypt::chacha20::block(&key, 1, &nonce);
    check(
        &block,
        "10f1e7e4d13b5915500fdd1fa32071c4\
         c7d1f4c733c068030422aa9ac3d46c4e\
         d2826446079faa0914c2d705d98b02a2\
         b5129cd1de164eb9cbd083e8a2503c4e",
    );
}

#[test]
fn poly1305_rfc8439_2_5_2() {
    let key_v = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_v);
    let tag = sharkpipe_tlsdecrypt::poly1305::mac(&key, b"Cryptographic Forum Research Group");
    check(&tag, "a8061dc1305136c6c22b8baf0c0127a9");
}

#[test]
fn poly1305_rfc8439_a3_vector_3() {
    let key_v = hex("36e5f6b5c5e06070f0efca96227a863e00000000000000000000000000000000");
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_v);
    let msg = b"Any submission to the IETF intended by the Contributor for publication as all or part of an IETF Internet-Draft or RFC and any statement made within the context of an IETF activity is considered an \"IETF Contribution\". Such statements include oral statements in IETF sessions, as well as written and electronic communications made at any time or place, which are addressed to";
    let tag = sharkpipe_tlsdecrypt::poly1305::mac(&key, msg);
    check(&tag, "f3477e7cd95417af89a6b8794c310cf0");
}

#[test]
fn chacha20_poly1305_aead_rfc8439_2_8_2() {
    let key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce_v = hex("070000004041424344454647");
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_v);
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = "d31a8d34648e60db7b86afbc53ef7ec2\
                       a4aded51296e08fea9e2b5a736ee62d6\
                       3dbea45e8ca9671282fafb69da92728b\
                       1a71de0a9e060b2905d6a5b67ecd3b36\
                       92ddbd7f2d778b8c9803aee328091b58\
                       fab324e4fad675945585808b4831d7bc\
                       3ff4def08e4b7a9de576d26586cec64b\
                       6116";
    let expected_tag = "1ae10b594f09e26a7e902ecbd0600691";

    let sealed = AeadAlg::ChaCha20Poly1305.seal(&key, &nonce, &aad, pt);
    check(
        &sealed,
        &format!("{}{}", expected_ct, expected_tag),
    );
    let opened = AeadAlg::ChaCha20Poly1305
        .open(&key, &nonce, &aad, &sealed)
        .expect("open must succeed");
    assert_eq!(opened, pt.to_vec());

    // Tamper check
    let mut bad = sealed.clone();
    bad[0] ^= 1;
    assert!(AeadAlg::ChaCha20Poly1305.open(&key, &nonce, &aad, &bad).is_none());
    let mut bad = sealed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(AeadAlg::ChaCha20Poly1305.open(&key, &nonce, &aad, &bad).is_none());
}

// ---------------------------------------------------------------- AEAD API behaviour

#[test]
fn aead_roundtrip_and_edge_cases() {
    let nonce = [7u8; 12];
    for (alg, key_len) in [
        (AeadAlg::Aes128Gcm, 16),
        (AeadAlg::Aes256Gcm, 32),
        (AeadAlg::ChaCha20Poly1305, 32),
    ] {
        assert_eq!(alg.key_len(), key_len);
        let key: Vec<u8> = (0..key_len as u8).collect();

        // empty aad + empty plaintext
        let sealed = alg.seal(&key, &nonce, &[], &[]);
        assert_eq!(sealed.len(), 16);
        assert_eq!(alg.open(&key, &nonce, &[], &sealed), Some(Vec::new()));

        // non-empty
        let pt = b"the quick brown fox jumps over the lazy dog";
        let aad = b"associated";
        let sealed = alg.seal(&key, &nonce, aad, pt);
        assert_eq!(sealed.len(), pt.len() + 16);
        assert_eq!(alg.open(&key, &nonce, aad, &sealed), Some(pt.to_vec()));

        // wrong aad fails
        assert!(alg.open(&key, &nonce, b"wrong", &sealed).is_none());
        // wrong key fails auth
        let mut other = key.clone();
        other[0] ^= 1;
        assert!(alg.open(&other, &nonce, aad, &sealed).is_none());
        // wrong key length: open -> None, seal -> empty (panic-free)
        assert!(alg.open(&key[..key_len - 1], &nonce, aad, &sealed).is_none());
        assert!(alg.seal(&key[..key_len - 1], &nonce, aad, pt).is_empty());
        // truncated input
        assert!(alg.open(&key, &nonce, aad, &sealed[..15]).is_none());
    }
}

// ---------------------------------------------------------------- TLS 1.3 HKDF-Expand-Label (RFC 8448)

#[test]
fn tls13_hkdf_expand_label_rfc8448() {
    // {server} derive read traffic keys for handshake data (simple 1-RTT handshake)
    let s_hs = hex("15 8a a7 ab 88 55 07 35 82 b4 1d 67 4b 40 55 ca bc c5 34 72 8f 65 93 14 86 1b 4e 08 e2 01 15 66");
    let (key, iv) = tls13_key_iv(HashAlg::Sha256, &s_hs, 16);
    check(&key, "2f 1f 91 86 63 d5 90 e7 42 11 49 a2 9d 94 b0 b6");
    check(&iv, "41 4d 54 85 23 5e 1a 68 87 93 bd 74");

    // {client} derive write traffic keys for application data
    let c_ap = hex("9e 40 64 6c e7 9a 7f 9d c0 5a f8 88 9b ce 65 52 87 5a fa 0b 06 df 00 87 f7 92 eb b7 c1 75 04 a5");
    let (key, iv) = tls13_key_iv(HashAlg::Sha256, &c_ap, 16);
    check(&key, "17 42 2d da 59 6e d5 d9 ac d8 90 e3 c6 3f 50 51");
    check(&iv, "5b 78 92 3d ee 08 57 90 33 e5 23 d9");

    // {server} derive write traffic keys for application data
    let s_ap = hex("a1 1a f9 f0 55 31 f8 56 ad 47 11 6b 45 a9 50 32 82 04 b4 f4 4b fb 6b 3a 4b 4f 1f 3f cb 63 16 43");
    let (key, iv) = tls13_key_iv(HashAlg::Sha256, &s_ap, 16);
    check(&key, "9f 02 28 3b 6c 9c 07 ef c2 6b b9 f2 ac 92 e3 56");
    check(&iv, "cf 78 2b 88 dd 83 54 9a ad f1 e9 84");

    // Derive-Secret with non-empty context:
    // master secret -> "c ap traffic" with handshake hash context
    let master = hex("18 df 06 84 3d 13 a0 8b f2 a4 49 84 4c 5f 8a 47 80 01 bc 4d 4c 62 79 84 d5 a4 1d a8 d0 40 29 19");
    let hash_ctx = hex("96 08 10 2a 0f 1c cc 6d b6 25 0b 7b 7e 41 7b 1a 00 0e aa da 3d aa e4 77 7a 76 86 c9 ff 83 df 13");
    let expanded = hkdf_expand_label(HashAlg::Sha256, &master, "c ap traffic", &hash_ctx, 32);
    check(
        &expanded,
        "9e 40 64 6c e7 9a 7f 9d c0 5a f8 88 9b ce 65 52\
         87 5a fa 0b 06 df 00 87 f7 92 eb b7 c1 75 04 a5",
    );

    // Structural check for SHA-384 variant: lengths, determinism, label separation.
    let secret = rep(0x42, 48);
    let k = hkdf_expand_label(HashAlg::Sha384, &secret, "key", &[], 32);
    let iv = hkdf_expand_label(HashAlg::Sha384, &secret, "iv", &[], 12);
    assert_eq!(k.len(), 32);
    assert_eq!(iv.len(), 12);
    assert_ne!(k, hkdf_expand_label(HashAlg::Sha384, &secret, "iv", &[], 32));
    assert_eq!(k, hkdf_expand_label(HashAlg::Sha384, &secret, "key", &[], 32));
    let (k2, iv2) = tls13_key_iv(HashAlg::Sha384, &secret, 32);
    assert_eq!(k2, k);
    assert_eq!(&iv2[..], &iv[..]);
}

// ---------------------------------------------------------------- TLS 1.2 PRF (NSS vectors via BouncyCastle PrfTest)

#[test]
fn tls12_prf_sha256_nss_vector() {
    let pms = hex("f8938ecc9edebc5030c0c6a441e213cd24e6f770a50dda07876f8d55da062bcadb386b411fd4fe4313a604fce6c17fbc");
    let chello_rand = hex("36c129d01a3200894b9179faac589d9835d58775f9b5ea3587cb8fd0364cae8c");
    let shello_rand = hex("f6c9575ed7ddd73e1f7d16eca115415812a43c2b747daaaae043abfb50053fce");
    let mut seed = chello_rand.clone();
    seed.extend_from_slice(&shello_rand);
    let ms = tls12_prf(HashAlg::Sha256, &pms, b"master secret", &seed, 48);
    check(
        &ms,
        "202c88c00f84a17a20027079604787461176455539e705be730890602c289a50\
         01e34eeb3a043e5d52a65e66125188bf",
    );

    let server_random = hex("ae6c806f8ad4d80784549dff28a4b58fd837681a51d928c3e30ee5ff14f39868");
    let client_random = hex("62e1fd91f23f558a605f28478c58cf72637b89784d959df7e946d3f07bd1b616");
    let kb = tls12_key_block(HashAlg::Sha256, &ms, &client_random, &server_random, 128);
    check(
        &kb,
        "d06139889fffac1e3a71865f504aa5d0d2a2e89506c6f2279b670c3e1b74f531\
         016a2530c51a3a0f7e1d6590d0f0566b2f387f8d11fd4f731cdd572d2eae927f\
         6f2f81410b25e6960be68985add6c38445ad9f8c64bf8068bf9a6679485d966f\
         1ad6f68b43495b10a683755ea2b858d70ccac7ec8b053c6bd41ca299d4e51928",
    );
}

#[test]
fn tls12_prf_sha384_nss_vector() {
    let pms = hex("a5e2642633f5b8c81ad3fe0c2fe3a8e5ef806b06121dd10df4bb0fe857bfdcf522558e05d2682c9a80c741a3aab1716f");
    let chello_rand = hex("abe4bf5527429ac8eb13574d2709e8012bd1a113c6d3b1d3aa2c3840518778ac");
    let shello_rand = hex("cb6e0b3eb02976b6466dfa9651c2919414f1648fd3a7838d02153e5bd39535b6");
    let mut seed = chello_rand.clone();
    seed.extend_from_slice(&shello_rand);
    let ms = tls12_prf(HashAlg::Sha384, &pms, b"master secret", &seed, 48);
    check(
        &ms,
        "b4d49bfa87747fe815457bc3da15073d6ac73389e703079a3503c09e14bd559a\
         5b3c7c601c7365f6ea8c68d3d9596827",
    );

    let server_random = hex("1b1c8568344a65c30828e7483c0e353e2c68641c9551efae6927d9cd627a107c");
    let client_random = hex("954b5fe1849c2ede177438261f099a2fcd884d001b9fe1de754364b1f6a6dd8e");
    let kb = tls12_key_block(HashAlg::Sha384, &ms, &client_random, &server_random, 128);
    check(
        &kb,
        "10fd89ef689c7ef033387b8a8f3e5e8e7c11f680f6bdd71fbac3246a73e98d45\
         d03185dde686e6b2369e4503e9dc5a6d2cee3e2bf2fa3f41d3de57dff3e197c8\
         a9d5f74cc2d277119d894f8584b07a0a5822f0bd68b3433ec6adaf5c9406c5f3\
         ddbb71bbe17ce98f3d4d5893d3179ef369f57aad908e2bf710639100c3ce7e0c",
    );
}

#[test]
fn derive_tls12_key_iv_layout() {
    // Expected values computed with an independent PowerShell/.NET HMAC implementation.
    let ms = hex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
    let cr = hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    let sr = hex("a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0");

    // key_block = client_key(16) || server_key(16) || client_iv(4) || server_iv(4)
    let (ck, civ) = derive_tls12_key_iv(HashAlg::Sha256, AeadAlg::Aes128Gcm, &ms, &cr, &sr, true);
    check(&ck, "e9e883e0a8108cc76fb3b220dc6dd049");
    check(&civ, "21d9ed81");
    let (sk, siv) = derive_tls12_key_iv(HashAlg::Sha256, AeadAlg::Aes128Gcm, &ms, &cr, &sr, false);
    check(&sk, "fde514669bc59fe22ed0d8c78a252358");
    check(&siv, "5005b96e");
    assert_eq!(ck.len() + sk.len() + civ.len() + siv.len(), 40);

    // key_block = client_key(32) || server_key(32) || client_iv(12) || server_iv(12)
    let (ck, civ) = derive_tls12_key_iv(HashAlg::Sha384, AeadAlg::ChaCha20Poly1305, &ms, &cr, &sr, true);
    check(&ck, "dab4f6c06a25b74b14d72d7db02416ede662044ad03e81aa20cfb5234d1549c9");
    check(&civ, "2cc152a112818af3ef71561c");
    let (sk, siv) = derive_tls12_key_iv(HashAlg::Sha384, AeadAlg::ChaCha20Poly1305, &ms, &cr, &sr, false);
    check(&sk, "5612a5a4891300032633ef3b19ee9ff2506853cf3dfe97330807a166ef8d5883");
    check(&siv, "ae263c887cbcbeb95c9b74a5");

    // AES-256-GCM/SHA-256: total 2*(32+4) = 72 bytes, length checks only.
    let (ck, civ) = derive_tls12_key_iv(HashAlg::Sha256, AeadAlg::Aes256Gcm, &ms, &cr, &sr, true);
    let (sk, siv) = derive_tls12_key_iv(HashAlg::Sha256, AeadAlg::Aes256Gcm, &ms, &cr, &sr, false);
    assert_eq!((ck.len(), civ.len(), sk.len(), siv.len()), (32, 4, 32, 4));
    assert_ne!(ck, sk);
}

// ---------------------------------------------------------------- KeyLog

#[test]
fn keylog_parse() {
    let text = "\
# comment line

CLIENT_RANDOM 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccdd
CLIENT_HANDSHAKE_TRAFFIC_SECRET 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 1111111111111111111111111111111111111111111111111111111111111111
SERVER_HANDSHAKE_TRAFFIC_SECRET 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 2222222222222222222222222222222222222222222222222222222222222222
CLIENT_TRAFFIC_SECRET_0 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 3333333333333333333333333333333333333333333333333333333333333333
SERVER_TRAFFIC_SECRET_0 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 4444444444444444444444444444444444444444444444444444444444444444
EXPORTER_SECRET 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 5555555555555555555555555555555555555555555555555555555555555555
SERVER_TRAFFIC_SECRET_0 ffe2030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 6666666666666666666666666666666666666666666666666666666666666666
malformed line without secret
CLIENT_RANDOM not-hex-in-even-length zzzz
CLIENT_RANDOM abc def
UNKNOWN_LABEL 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 zz
";

    let kl = KeyLog::parse(text);
    assert_eq!(kl.len(), 2);
    assert!(!kl.is_empty());

    let cr = hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    let e = kl.get(&cr).expect("entry for first client_random");
    assert_eq!(e.client_random, cr);
    assert_eq!(
        e.master_secret.as_deref(),
        Some(hex("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccdd").as_slice())
    );
    assert_eq!(e.client_handshake_secret.as_deref(), Some(rep(0x11, 32).as_slice()));
    assert_eq!(e.server_handshake_secret.as_deref(), Some(rep(0x22, 32).as_slice()));
    assert_eq!(e.client_traffic_secret_0.as_deref(), Some(rep(0x33, 32).as_slice()));
    assert_eq!(e.server_traffic_secret_0.as_deref(), Some(rep(0x44, 32).as_slice()));
    assert_eq!(e.exporter_secret.as_deref(), Some(rep(0x55, 32).as_slice()));

    let cr2 = hex("ffe2030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    let e2 = kl.get(&cr2).expect("entry for second client_random");
    assert_eq!(e2.server_traffic_secret_0.as_deref(), Some(rep(0x66, 32).as_slice()));
    assert!(e2.master_secret.is_none());

    assert_eq!(kl.entries().count(), 2);
    assert!(kl.get(&[0u8; 32]).is_none());

    let empty = KeyLog::parse("# only comments\n\n");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
}
