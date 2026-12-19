//! QUIC dissection tests (RFC 9000 / RFC 9001 / RFC 9369).

use md5::{Digest, Md5};
use sharkpipe_core::bytes::{hex, internet_checksum};
use sharkpipe_core::capture::{Capture, CaptureOptions};
use sharkpipe_core::dissect::quic;
use sharkpipe_core::types::{FieldValue, Packet, RawFrame};
use sharkpipe_tlsdecrypt::{hkdf_expand_label, hkdf_extract, AeadAlg, HashAlg};

// ---------------------------------------------------------------------------
// RFC test vectors (official Appendix A of RFC 9001 and RFC 9369)
// ---------------------------------------------------------------------------

/// RFC 9001 A.2 — protected client Initial packet (1200 bytes).
const A2_CLIENT_INITIAL_HEX: &str = "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c2084dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f89937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009ddc324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450efc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e72404790a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd46840647e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934";
/// RFC 9001 A.3 — protected server Initial packet (135 bytes).
const A3_SERVER_INITIAL_HEX: &str = "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee";
/// RFC 9001 A.4 — Retry packet (36 bytes).
const A4_RETRY_HEX: &str = "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba";
/// RFC 9369 A.2 — QUIC v2 protected client Initial packet (1200 bytes).
const V2_CLIENT_INITIAL_HEX: &str = "d76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485dd04de806071bf03dceebfa162e75d6c96058bdbfb127cdfcbf903388e99ad049f9a3dd4425ae4d0992cfff18ecf0fdb5a842d09747052f17ac2053d21f57c5d250f2c4f0e0202b70785b7946e992e58a59ac52dea6774d4f03b55545243cf1a12834e3f249a78d395e0d18f4d766004f1a2674802a747eaa901c3f10cda5500cb9122faa9f1df66c392079a1b40f0de1c6054196a11cbea40afb6ef5253cd6818f6625efce3b6def6ba7e4b37a40f7732e093daa7d52190935b8da58976ff3312ae50b187c1433c0f028edcc4c2838b6a9bfc226ca4b4530e7a4ccee1bfa2a3d396ae5a3fb512384b2fdd851f784a65e03f2c4fbe11a53c7777c023462239dd6f7521a3f6c7d5dd3ec9b3f233773d4b46d23cc375eb198c63301c21801f6520bcfb7966fc49b393f0061d974a2706df8c4a9449f11d7f3d2dcbb90c6b877045636e7c0c0fe4eb0f697545460c806910d2c355f1d253bc9d2452aaa549e27a1fac7cf4ed77f322e8fa894b6a83810a34b361901751a6f5eb65a0326e07de7c1216ccce2d0193f958bb3850a833f7ae432b65bc5a53975c155aa4bcb4f7b2c4e54df16efaf6ddea94e2c50b4cd1dfe06017e0e9d02900cffe1935e0491d77ffb4fdf85290fdd893d577b1131a610ef6a5c32b2ee0293617a37cbb08b847741c3b8017c25ca9052ca1079d8b78aebd47876d330a30f6a8c6d61dd1ab5589329de714d19d61370f8149748c72f132f0fc99f34d766c6938597040d8f9e2bb522ff99c63a344d6a2ae8aa8e51b7b90a4a806105fcbca31506c446151adfeceb51b91abfe43960977c87471cf9ad4074d30e10d6a7f03c63bd5d4317f68ff325ba3bd80bf4dc8b52a0ba031758022eb025cdd770b44d6d6cf0670f4e990b22347a7db848265e3e5eb72dfe8299ad7481a408322cac55786e52f633b2fb6b614eaed18d703dd84045a274ae8bfa73379661388d6991fe39b0d93debb41700b41f90a15c4d526250235ddcd6776fc77bc97e7a417ebcb31600d01e57f32162a8560cacc7e27a096d37a1a86952ec71bd89a3e9a30a2a26162984d7740f81193e8238e61f6b5b984d4d3dfa033c1bb7e4f0037febf406d91c0dccf32acf423cfa1e7071010d3f270121b493ce85054ef58bada42310138fe081adb04e2bd901f2f13458b3d6758158197107c14ebb193230cd1157380aa79cae1374a7c1e5bbcb80ee23e06ebfde206bfb0fcbc0edc4ebec309661bdd908d532eb0c6adc38b7ca7331dce8dfce39ab71e7c32d318d136b6100671a1ae6a6600e3899f31f0eed19e3417d134b90c9058f8632c798d4490da4987307cba922d61c39805d072b589bd52fdf1e86215c2d54e6670e07383a27bbffb5addf47d66aa85a0c6f9f32e59d85a44dd5d3b22dc2be80919b490437ae4f36a0ae55edf1d0b5cb4e9a3ecabee93dfc6e38d209d0fa6536d27a5d6fbb17641cde27525d61093f1b28072d111b2b4ae5f89d5974ee12e5cf7d5da4d6a31123041f33e61407e76cffcdcfd7e19ba58cf4b536f4c4938ae79324dc402894b44faf8afbab35282ab659d13c93f70412e85cb199a37ddec600545473cfb5a05e08d0b209973b2172b4d21fb69745a262ccde96ba18b2faa745b6fe189cf772a9f84cbfc";
/// RFC 9001 A.5 — protected ChaCha20 short-header packet (PING).
const A5_SHORT_PACKET_HEX: &str = "4cfe4189655e5cd55c41f69080575d7999c25a5bfb";

const JA3_RFC9001_A2: &str = "41bc9ae914d6cb3bd0bd0a5453ab7d7f";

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
// Raw frame builders (eth / ipv4 / udp)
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
    v.extend_from_slice(&0u16.to_be_bytes()); // checksum 0 = unverified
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

fn f_bool(pkt: &Packet, name: &str) -> Option<bool> {
    pkt.fields(name).find_map(|f| match f.value {
        FieldValue::Bool(v) => Some(v),
        _ => None,
    })
}

fn all_u64(pkt: &Packet, name: &str) -> Vec<u64> {
    pkt.fields(name)
        .filter_map(|f| match f.value {
            FieldValue::U64(v) => Some(v),
            _ => None,
        })
        .collect()
}

fn all_str(pkt: &Packet, name: &str) -> Vec<String> {
    pkt.fields(name)
        .filter_map(|f| f.value.as_str().map(|s| s.to_string()))
        .collect()
}

fn assert_invariants(cap: &Capture) {
    assert!(
        cap.invariants.ok,
        "invariants failed: {:#?}",
        cap.invariants
    );
}

// ---------------------------------------------------------------------------
// Synthetic QUIC packet protection helpers (RFC 9001 §5)
// ---------------------------------------------------------------------------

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

/// Seal `plaintext` with `keys` using the given uncompressed header and apply
/// header protection. `hdr` already includes the packet number bytes.
fn seal_and_protect(mut hdr: Vec<u8>, pn_offset: usize, pn: u64, pn_len: usize, plaintext: Vec<u8>, k: &Keys) -> Vec<u8> {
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
    // Long header masks the low 4 bits of the first byte; short header masks
    // the low 5 bits (RFC 9001 §5.4.1).
    let first_mask = if hdr[0] & 0x80 != 0 { 0x0f } else { 0x1f };
    hdr[0] ^= mask[0] & first_mask;
    for i in 0..pn_len {
        hdr[pn_offset + i] ^= mask[1 + i];
    }
    hdr.extend_from_slice(&ct);
    hdr
}

fn protect_long(
    ptype: u8, // 0 Initial, 2 Handshake
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    pn_len: usize,
    mut plaintext: Vec<u8>,
    k: &Keys,
) -> Vec<u8> {
    // PAD so the header-protection sample fits even for tiny plaintexts.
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
        hdr.push(0x00); // empty token
    }
    let length = pn_len + plaintext.len() + 16;
    hdr.extend_from_slice(&enc_varint(length as u64));
    let pn_offset = hdr.len();
    for i in 0..pn_len {
        hdr.push(((pn >> (8 * (pn_len - 1 - i))) & 0xff) as u8);
    }
    seal_and_protect(hdr, pn_offset, pn, pn_len, plaintext, k)
}

fn protect_short(
    dcid: &[u8],
    pn: u64,
    pn_len: usize,
    plaintext: Vec<u8>,
    k: &Keys,
) -> Vec<u8> {
    protect_short_phase(dcid, pn, pn_len, false, plaintext, k)
}

/// Short-header packet with an explicit Key Phase bit (RFC 9001 §6.1).
fn protect_short_phase(
    dcid: &[u8],
    pn: u64,
    pn_len: usize,
    key_phase: bool,
    mut plaintext: Vec<u8>,
    k: &Keys,
) -> Vec<u8> {
    let min_plain = 4usize.saturating_sub(pn_len);
    while plaintext.len() < min_plain {
        plaintext.push(0x00);
    }
    let mut hdr = Vec::new();
    let phase_bit = if key_phase { 0x04 } else { 0x00 };
    hdr.push(0x40 | phase_bit | ((pn_len - 1) as u8));
    hdr.extend_from_slice(dcid);
    let pn_offset = hdr.len();
    for i in 0..pn_len {
        hdr.push(((pn >> (8 * (pn_len - 1 - i))) & 0xff) as u8);
    }
    seal_and_protect(hdr, pn_offset, pn, pn_len, plaintext, k)
}

// ---------------------------------------------------------------------------
// Synthetic TLS handshake / QUIC frame builders
// ---------------------------------------------------------------------------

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

fn client_hello_body(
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

fn server_hello_body(random: &[u8; 32], suite: u16, version: u16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x0303u16.to_be_bytes());
    b.extend_from_slice(random);
    b.push(0); // session id
    b.extend_from_slice(&suite.to_be_bytes());
    b.push(0); // compression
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

fn md5_hex(s: &str) -> String {
    let d = Md5::digest(s.as_bytes());
    hex(&d[..])
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn looks_like_accepts_quic_vectors_and_rejects_non_quic() {
    let a2 = hex_bytes(A2_CLIENT_INITIAL_HEX);
    let a3 = hex_bytes(A3_SERVER_INITIAL_HEX);
    let a4 = hex_bytes(A4_RETRY_HEX);
    let v2 = hex_bytes(V2_CLIENT_INITIAL_HEX);
    let a5 = hex_bytes(A5_SHORT_PACKET_HEX);
    assert!(quic::looks_like(&a2));
    assert!(quic::looks_like(&a3));
    assert!(quic::looks_like(&a4));
    assert!(quic::looks_like(&v2));
    // Short header packets are not recognised by looks_like (port dispatch only).
    assert!(!quic::looks_like(&a5));
    assert!(!quic::looks_like(&[]));
    assert!(!quic::looks_like(&[0x01, 0x00, 0x00]));
    // DNS query-ish payload.
    assert!(!quic::looks_like(&[0x1a, 0x2b, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]));
    // Long header bit set, bad version.
    assert!(!quic::looks_like(&[0xc0, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00]));
    // Missing fixed bit.
    assert!(!quic::looks_like(&[0x80, 0, 0, 0, 1, 0x00, 0x00]));
    // CID length > 20.
    assert!(!quic::looks_like(&[0xc0, 0, 0, 0, 1, 21, 0x00]));
}

#[test]
fn rfc9001_a2_client_initial_decrypts_with_clienthello_fields() {
    let payload = hex_bytes(A2_CLIENT_INITIAL_HEX);
    let cap = Capture::from_raw("quic-a2".into(), vec![quic_frame(1, &payload, true)]);
    assert_invariants(&cap);
    let pkt = cap.frame(1).unwrap();
    assert!(pkt.has_protocol("quic"));
    assert_eq!(f_u64(pkt, "quic.header.form"), Some(1));
    assert_eq!(f_str(pkt, "quic.version"), Some("0x00000001"));
    assert_eq!(f_u64(pkt, "quic.long.packet_type"), Some(0));
    assert_eq!(f_str(pkt, "quic.dcid"), Some("8394c8f03e515708"));
    assert_eq!(f_str(pkt, "quic.scid"), Some(""));
    assert_eq!(f_u64(pkt, "quic.token_length"), Some(0));
    assert_eq!(f_u64(pkt, "quic.connection.number"), Some(0));
    assert_eq!(f_u64(pkt, "quic.packet_number"), Some(2));
    assert_eq!(f_bool(pkt, "quic.decrypted"), Some(true));
    let frame_types = all_u64(pkt, "quic.frame.type");
    assert_eq!(frame_types, vec![6, 0], "CRYPTO + coalesced PADDING");

    // TLS ClientHello parsed out of the Initial CRYPTO frame.
    assert_eq!(all_u64(pkt, "tls.handshake.type"), vec![1]);
    assert_eq!(f_str(pkt, "tls.handshake.extensions_server_name"), Some("example.com"));
    assert_eq!(f_str(pkt, "tls.handshake.alpn.protocols"), Some("alpn"));
    assert_eq!(f_str(pkt, "tls.handshake.supported_versions"), Some("0x0304"));
    assert_eq!(
        all_str(pkt, "tls.handshake.ciphersuite"),
        vec!["0x1301".to_string(), "0x1302".to_string()]
    );
    assert_eq!(f_str(pkt, "tls.handshake.ja3"), Some(JA3_RFC9001_A2));
    assert_eq!(f_str(pkt, "tls.handshake.version"), Some("0x0303"));

    // All fields live on the quic layer (single layer tiling the UDP payload).
    let quic_layers: Vec<_> = pkt.layers.iter().filter(|l| l.protocol == "quic").collect();
    assert_eq!(quic_layers.len(), 1);
    assert!(quic_layers[0]
        .fields
        .iter()
        .any(|f| f.name == "tls.handshake.ja3"));
}

#[test]
fn rfc9001_a2_then_a3_server_initial_decrypts_with_server_keys() {
    let a2 = hex_bytes(A2_CLIENT_INITIAL_HEX);
    let a3 = hex_bytes(A3_SERVER_INITIAL_HEX);
    let cap = Capture::from_raw(
        "quic-a2-a3".into(),
        vec![quic_frame(1, &a2, true), quic_frame(2, &a3, false)],
    );
    assert_invariants(&cap);

    let p1 = cap.frame(1).unwrap();
    assert_eq!(f_u64(p1, "quic.connection.number"), Some(0));
    assert_eq!(f_bool(p1, "quic.decrypted"), Some(true));

    let p2 = cap.frame(2).unwrap();
    assert_eq!(f_u64(p2, "quic.header.form"), Some(1));
    assert_eq!(f_u64(p2, "quic.long.packet_type"), Some(0));
    assert_eq!(f_str(p2, "quic.version"), Some("0x00000001"));
    assert_eq!(f_str(p2, "quic.dcid"), Some(""));
    assert_eq!(f_str(p2, "quic.scid"), Some("f067a5502a4262b5"));
    assert_eq!(f_u64(p2, "quic.connection.number"), Some(0));
    assert_eq!(f_u64(p2, "quic.packet_number"), Some(1));
    assert_eq!(f_bool(p2, "quic.decrypted"), Some(true));
    assert_eq!(all_u64(p2, "quic.frame.type"), vec![2, 6], "ACK + CRYPTO");

    // ServerHello field extraction.
    assert_eq!(all_u64(p2, "tls.handshake.type"), vec![2]);
    assert_eq!(all_str(p2, "tls.handshake.ciphersuite"), vec!["0x1301".to_string()]);
    assert_eq!(f_str(p2, "tls.handshake.version"), Some("0x0304"));
}

#[test]
fn rfc9001_a3_server_initial_standalone_does_not_panic() {
    // Without the client's Initial packet the server's original DCID is unknown,
    // so decryption cannot succeed (tag mismatch) — must not panic and must
    // still emit header fields with decrypted=false.
    let a3 = hex_bytes(A3_SERVER_INITIAL_HEX);
    let cap = Capture::from_raw("quic-a3-only".into(), vec![quic_frame(1, &a3, false)]);
    assert_invariants(&cap);
    let pkt = cap.frame(1).unwrap();
    assert_eq!(f_u64(pkt, "quic.header.form"), Some(1));
    assert_eq!(f_u64(pkt, "quic.long.packet_type"), Some(0));
    assert_eq!(f_u64(pkt, "quic.connection.number"), Some(0));
    assert_eq!(f_str(pkt, "quic.scid"), Some("f067a5502a4262b5"));
}

#[test]
fn rfc9001_a4_retry_fields() {
    let a4 = hex_bytes(A4_RETRY_HEX);
    let cap = Capture::from_raw("quic-a4".into(), vec![quic_frame(1, &a4, false)]);
    assert_invariants(&cap);
    let pkt = cap.frame(1).unwrap();
    assert!(pkt.has_protocol("quic"));
    assert_eq!(f_u64(pkt, "quic.header.form"), Some(1));
    assert_eq!(f_str(pkt, "quic.version"), Some("0x00000001"));
    assert_eq!(f_u64(pkt, "quic.long.packet_type"), Some(3));
    assert_eq!(f_str(pkt, "quic.dcid"), Some(""));
    assert_eq!(f_str(pkt, "quic.scid"), Some("f067a5502a4262b5"));
    assert_eq!(f_bool(pkt, "quic.decrypted"), Some(false));
    assert_eq!(f_u64(pkt, "quic.connection.number"), Some(0));
}

#[test]
fn rfc9369_v2_client_initial_decrypts() {
    let v2 = hex_bytes(V2_CLIENT_INITIAL_HEX);
    let cap = Capture::from_raw("quic-v2".into(), vec![quic_frame(1, &v2, true)]);
    assert_invariants(&cap);
    let pkt = cap.frame(1).unwrap();
    assert_eq!(f_u64(pkt, "quic.header.form"), Some(1));
    assert_eq!(f_str(pkt, "quic.version"), Some("0x6b3343cf"));
    // v2 type bits remap: raw 0b01 is Initial and is normalized to 0.
    assert_eq!(f_u64(pkt, "quic.long.packet_type"), Some(0));
    assert_eq!(f_str(pkt, "quic.dcid"), Some("8394c8f03e515708"));
    assert_eq!(f_u64(pkt, "quic.packet_number"), Some(2));
    assert_eq!(f_bool(pkt, "quic.decrypted"), Some(true));
    assert_eq!(f_str(pkt, "tls.handshake.extensions_server_name"), Some("example.com"));
    assert_eq!(f_str(pkt, "tls.handshake.alpn.protocols"), Some("alpn"));
    assert_eq!(f_str(pkt, "tls.handshake.ja3"), Some(JA3_RFC9001_A2));
}

#[test]
fn synthetic_client_hello_fields_and_ja3() {
    let dcid = hex_bytes("1122334455667788");
    let scid = hex_bytes("99aabbccddeeff00");
    let random: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let body = client_hello_body(
        &random,
        "quic.example.com",
        &["h3", "h3-29"],
        &[0x1301, 0x1302, 0x1303],
        &[0x0304],
        &[0x001d, 0x0017],
    );
    let plain = crypto_frame(0, &hs_msg(1, &body));
    let keys = initial_keys(&dcid, true);
    let packet = protect_long(0, 0x00000001, &dcid, &scid, 0, 2, plain, &keys);

    let cap = Capture::from_raw("quic-synth".into(), vec![quic_frame(1, &packet, true)]);
    assert_invariants(&cap);
    let pkt = cap.frame(1).unwrap();
    assert_eq!(f_str(pkt, "quic.dcid"), Some("1122334455667788"));
    assert_eq!(f_str(pkt, "quic.scid"), Some("99aabbccddeeff00"));
    assert_eq!(f_u64(pkt, "quic.packet_number"), Some(0));
    assert_eq!(f_bool(pkt, "quic.decrypted"), Some(true));
    assert_eq!(f_str(pkt, "tls.handshake.extensions_server_name"), Some("quic.example.com"));
    assert_eq!(f_str(pkt, "tls.handshake.alpn.protocols"), Some("h3,h3-29"));
    assert_eq!(f_str(pkt, "tls.handshake.supported_versions"), Some("0x0304"));
    assert_eq!(
        all_str(pkt, "tls.handshake.ciphersuite"),
        vec![
            "0x1301".to_string(),
            "0x1302".to_string(),
            "0x1303".to_string()
        ]
    );
    // JA3: version 771; ciphers 1301,1302,1303 -> 4865-4866-4867;
    // extensions in wire order 0x0000,0x000a,0x0010,0x002b -> 0-10-16-43;
    // groups 29-23; no point formats.
    let expected_ja3 = md5_hex("771,4865-4866-4867,0-10-16-43,29-23,");
    assert_eq!(f_str(pkt, "tls.handshake.ja3"), Some(expected_ja3.as_str()));
}

#[test]
fn coalesced_initial_and_handshake_packets_tile() {
    let dcid = hex_bytes("0a0b0c0d0e0f1011");
    let scid = hex_bytes("a1a2a3a4a5a6a7a8");
    let random = [0x5au8; 32];
    let body = client_hello_body(&random, "tile.example", &["h3"], &[0x1301], &[0x0304], &[]);
    let init_plain = crypto_frame(0, &hs_msg(1, &body));
    let init = protect_long(0, 0x00000001, &dcid, &scid, 0, 2, init_plain, &initial_keys(&dcid, true));
    // A Handshake packet coalesced after the Initial (no keylog secrets -> not decryptable).
    let hs_plain = crypto_frame(0, &hs_msg(2, &[0x03, 0x03, 0x00]));
    let hs = protect_long(
        2,
        0x00000001,
        &scid,
        &dcid,
        0,
        2,
        hs_plain,
        &keys_from_secret(&[0x77u8; 32], AeadAlg::Aes128Gcm, V1_LABELS),
    );
    let mut payload = init.clone();
    payload.extend_from_slice(&hs);
    let cap = Capture::from_raw("quic-coalesced".into(), vec![quic_frame(1, &payload, true)]);
    assert_invariants(&cap);
    let pkt = cap.frame(1).unwrap();
    let quic_layers: Vec<_> = pkt.layers.iter().filter(|l| l.protocol == "quic").collect();
    assert_eq!(quic_layers.len(), 2, "coalesced Initial + Handshake");
    assert_eq!(quic_layers[0].start + init.len(), quic_layers[1].start);
    // First layer decrypted, second not (no keys available).
    let dec: Vec<_> = pkt
        .fields("quic.decrypted")
        .map(|f| f.value.clone())
        .collect();
    assert_eq!(dec, vec![FieldValue::Bool(true), FieldValue::Bool(false)]);
    // TLS fields from the ClientHello attached to the first (decrypted) packet.
    assert_eq!(f_str(pkt, "tls.handshake.extensions_server_name"), Some("tile.example"));
}

#[test]
fn keylog_decrypts_handshake_and_1rtt_streams() {
    // Deterministic keylog secrets for a synthetic connection.
    let random: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(0x21));
    let random_hex = hex(&random);
    let c_hs = [0x11u8; 32];
    let s_hs = [0x22u8; 32];
    let c_app = [0x33u8; 32];
    let s_app = [0x44u8; 32];
    let keylog_text = format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\nSERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\nCLIENT_TRAFFIC_SECRET_0 {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
        random_hex, hex(&c_hs),
        random_hex, hex(&s_hs),
        random_hex, hex(&c_app),
        random_hex, hex(&s_app),
    );

    let cid_c = hex_bytes("0102030405060708"); // client-chosen DCID
    let cid_s = hex_bytes("a1a2a3a4a5a6a7a8"); // client SCID
    let cid_srv = hex_bytes("b1b2b3b4b5b6b7b8"); // server SCID

    // Frame 1: client Initial carrying the ClientHello.
    let ch_body = client_hello_body(&random, "h3.example", &["h3"], &[0x1301], &[0x0304], &[]);
    let init_plain = crypto_frame(0, &hs_msg(1, &ch_body));
    let init = protect_long(0, 0x00000001, &cid_c, &cid_s, 0, 2, init_plain, &initial_keys(&cid_c, true));

    // Frame 2: server Handshake with ServerHello encrypted under server handshake key.
    let sh_body = server_hello_body(&[0x99u8; 32], 0x1301, 0x0304);
    let hs_plain = crypto_frame(0, &hs_msg(2, &sh_body));
    let s_hs_keys = keys_from_secret(&s_hs, AeadAlg::Aes128Gcm, V1_LABELS);
    let hs_pkt = protect_long(2, 0x00000001, &cid_s, &cid_srv, 1, 2, hs_plain, &s_hs_keys);

    // Frame 3: server 1-RTT short-header packet (stream 0: "hello h3" FIN).
    let mut stream_plain = vec![0x0b]; // STREAM | LEN | FIN, no offset
    stream_plain.extend_from_slice(&enc_varint(0));
    stream_plain.extend_from_slice(&enc_varint(8));
    stream_plain.extend_from_slice(b"hello h3");
    let s_app_keys = keys_from_secret(&s_app, AeadAlg::Aes128Gcm, V1_LABELS);
    let app_pkt = protect_short(&cid_s, 1, 2, stream_plain, &s_app_keys);

    // Frame 4: client 1-RTT short-header packet (stream 0 at offset 8: "world").
    let mut stream_plain2 = vec![0x0e]; // STREAM | OFF | LEN (no FIN)
    stream_plain2.extend_from_slice(&enc_varint(0));
    stream_plain2.extend_from_slice(&enc_varint(8));
    stream_plain2.extend_from_slice(&enc_varint(5));
    stream_plain2.extend_from_slice(b"world");
    let c_app_keys = keys_from_secret(&c_app, AeadAlg::Aes128Gcm, V1_LABELS);
    let app_pkt2 = protect_short(&cid_srv, 1, 2, stream_plain2, &c_app_keys);

    let cap = Capture::from_raw_with_options(
        "quic-keylog".into(),
        vec![
            quic_frame(1, &init, true),
            quic_frame(2, &hs_pkt, false),
            quic_frame(3, &app_pkt, false),
            quic_frame(4, &app_pkt2, true),
        ],
        &CaptureOptions {
            keylog: Some(keylog_text),
            ..Default::default()
        },
    );

    assert_invariants(&cap);
    let p1 = cap.frame(1).unwrap();
    assert_eq!(f_u64(p1, "quic.connection.number"), Some(0));
    assert_eq!(f_bool(p1, "quic.decrypted"), Some(true));

    let p2 = cap.frame(2).unwrap();
    assert_eq!(f_u64(p2, "quic.header.form"), Some(1));
    assert_eq!(f_u64(p2, "quic.long.packet_type"), Some(2));
    assert_eq!(f_str(p2, "quic.dcid"), Some("a1a2a3a4a5a6a7a8"));
    assert_eq!(f_str(p2, "quic.scid"), Some("b1b2b3b4b5b6b7b8"));
    assert_eq!(f_u64(p2, "quic.packet_number"), Some(1));
    assert_eq!(f_bool(p2, "quic.decrypted"), Some(true));
    assert_eq!(f_u64(p2, "quic.connection.number"), Some(0));
    assert_eq!(all_u64(p2, "quic.frame.type"), vec![6]);
    assert_eq!(all_u64(p2, "tls.handshake.type"), vec![2]);
    assert_eq!(all_str(p2, "tls.handshake.ciphersuite"), vec!["0x1301".to_string()]);
    assert_eq!(f_str(p2, "tls.handshake.version"), Some("0x0304"));

    let p3 = cap.frame(3).unwrap();
    assert_eq!(f_u64(p3, "quic.header.form"), Some(0));
    assert_eq!(f_str(p3, "quic.dcid"), Some("a1a2a3a4a5a6a7a8"));
    assert_eq!(f_u64(p3, "quic.packet_number"), Some(1));
    assert_eq!(f_bool(p3, "quic.decrypted"), Some(true));
    assert_eq!(f_u64(p3, "quic.connection.number"), Some(0));
    assert_eq!(all_u64(p3, "quic.frame.type"), vec![0x0b]);

    let p4 = cap.frame(4).unwrap();
    assert_eq!(f_u64(p4, "quic.header.form"), Some(0));
    assert_eq!(f_str(p4, "quic.dcid"), Some("b1b2b3b4b5b6b7b8"));
    assert_eq!(f_bool(p4, "quic.decrypted"), Some(true));
    assert_eq!(f_u64(p4, "quic.connection.number"), Some(0));
    assert_eq!(all_u64(p4, "quic.frame.type"), vec![0x0e]);
}

#[test]
fn malformed_and_truncated_inputs_fall_back_to_data_without_panicking() {
    let a2 = hex_bytes(A2_CLIENT_INITIAL_HEX);
    let mut garbage = vec![0x5au8; 100];
    garbage[0] = 0x00;
    let mut bad_version = vec![0x00u8; 100];
    bad_version[0] = 0xc0;
    bad_version[1..5].copy_from_slice(&0xdeadbeefu32.to_be_bytes());
    bad_version[5] = 0x04;
    let short_trunc = a2[..10].to_vec();
    let header_only_trunc = a2[..30].to_vec();
    let short_hdr_small = {
        let mut v = vec![0x40u8; 10];
        v[0] = 0x43;
        v
    };
    // Initial header whose token length is an enormous 8-byte varint.
    let huge_token = vec![
        0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x01, 0x02, 0x03,
    ];
    // Initial header with a valid empty token but an enormous Length varint.
    let huge_len = vec![
        0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
    ];

    let frames = vec![
        quic_frame(1, &garbage, true),
        quic_frame(2, &bad_version, true),
        quic_frame(3, &short_trunc, true),
        quic_frame(4, &header_only_trunc, true),
        quic_frame(5, &short_hdr_small, true),
        quic_frame(6, &huge_token, true),
        quic_frame(7, &huge_len, true),
    ];
    let cap = Capture::from_raw("quic-malformed".into(), frames);
    assert_invariants(&cap);

    let p1 = cap.frame(1).unwrap();
    assert!(!p1.has_protocol("quic"));
    assert_eq!(p1.top_protocol, "data");

    let p2 = cap.frame(2).unwrap();
    assert!(!p2.has_protocol("quic"));
    assert_eq!(p2.top_protocol, "data");

    let p3 = cap.frame(3).unwrap();
    assert!(!p3.has_protocol("quic"));
    assert_eq!(p3.top_protocol, "data");

    // Truncated after the full header: surfaced as QUIC with decrypted=false.
    let p4 = cap.frame(4).unwrap();
    assert!(p4.has_protocol("quic"));
    assert_eq!(f_u64(p4, "quic.header.form"), Some(1));
    assert_eq!(f_str(p4, "quic.dcid"), Some("8394c8f03e515708"));
    assert_eq!(f_bool(p4, "quic.decrypted"), Some(false));
    assert!(p4.expert.iter().any(|e| e.message.contains("truncated")));

    let p5 = cap.frame(5).unwrap();
    assert!(!p5.has_protocol("quic"));
    assert_eq!(p5.top_protocol, "data");

    let p6 = cap.frame(6).unwrap();
    assert!(!p6.has_protocol("quic"));
    assert_eq!(p6.top_protocol, "data");

    // Enormous declared length clamps to the captured payload.
    let p7 = cap.frame(7).unwrap();
    assert!(p7.has_protocol("quic"));
    assert_eq!(f_bool(p7, "quic.decrypted"), Some(false));
}

#[test]
fn dissection_is_deterministic() {
    let a2 = hex_bytes(A2_CLIENT_INITIAL_HEX);
    let a3 = hex_bytes(A3_SERVER_INITIAL_HEX);
    let build = || {
        Capture::from_raw(
            "quic-determinism".into(),
            vec![quic_frame(1, &a2, true), quic_frame(2, &a3, false)],
        )
    };
    let c1 = build();
    let c2 = build();
    assert_invariants(&c1);
    assert_invariants(&c2);
    let j1 = serde_json::to_string(&c1.frames).unwrap();
    let j2 = serde_json::to_string(&c2.frames).unwrap();
    assert_eq!(j1, j2, "dissection output must be deterministic");
}

#[test]
fn multiple_connections_numbered_in_first_seen_order() {
    let mut payloads = Vec::new();
    for i in 0..2u8 {
        let dcid = [0x10 + i, 0x20 + i, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let scid = [0x90 + i, 0xa0, 0xb0, 0xc0];
        let random = [0x60u8 + i; 32];
        let body = client_hello_body(&random, "c.example", &["h3"], &[0x1301], &[0x0304], &[]);
        let plain = crypto_frame(0, &hs_msg(1, &body));
        let keys = initial_keys(&dcid, true);
        payloads.push(protect_long(0, 0x00000001, &dcid, &scid, 0, 2, plain, &keys));
    }
    let cap = Capture::from_raw(
        "quic-conns".into(),
        vec![
            quic_frame(1, &payloads[0], true),
            quic_frame(2, &payloads[1], true),
        ],
    );
    assert_invariants(&cap);
    assert_eq!(f_u64(cap.frame(1).unwrap(), "quic.connection.number"), Some(0));
    assert_eq!(f_u64(cap.frame(2).unwrap(), "quic.connection.number"), Some(1));
    // Determinism across repeated runs.
    let cap2 = Capture::from_raw(
        "quic-conns".into(),
        vec![
            quic_frame(1, &payloads[0], true),
            quic_frame(2, &payloads[1], true),
        ],
    );
    assert_eq!(
        serde_json::to_string(&cap.frames).unwrap(),
        serde_json::to_string(&cap2.frames).unwrap()
    );
}

// ---------------------------------------------------------------------------
// 0-RTT (early data) and 1-RTT key update (RFC 9001 §5.2 / §6)
// ---------------------------------------------------------------------------

fn stream_frame(sid: u64, data: &[u8]) -> Vec<u8> {
    let mut v = vec![0x0a]; // STREAM | LEN (no offset, no FIN)
    v.extend_from_slice(&enc_varint(sid));
    v.extend_from_slice(&enc_varint(data.len() as u64));
    v.extend_from_slice(data);
    v
}

/// Derive the next 1-RTT generation: secret_{N+1} = HKDF-Expand-Label(secret_N,
/// "quic ku", "", 32). The header protection key stays the original one
/// (RFC 9001 §6.1).
fn updated_1rtt_keys(prev_secret: &[u8], original_hp: &[u8]) -> (Vec<u8>, Keys) {
    let next = hkdf_expand_label(HashAlg::Sha256, prev_secret, "quic ku", &[], 32);
    let mut k = keys_from_secret(&next, AeadAlg::Aes128Gcm, V1_LABELS);
    k.hp = original_hp.to_vec();
    (next, k)
}

#[test]
fn quic_0rtt_long_packet_decrypts_with_early_secret() {
    let random: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(0x40));
    let random_hex = hex(&random);
    let c_early = [0x5au8; 32];
    let c_app = [0x33u8; 32];
    let s_app = [0x44u8; 32];
    let keylog_text = format!(
        "CLIENT_EARLY_TRAFFIC_SECRET {} {}\nCLIENT_TRAFFIC_SECRET_0 {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
        random_hex,
        hex(&c_early),
        random_hex,
        hex(&c_app),
        random_hex,
        hex(&s_app),
    );

    let cid_c = hex_bytes("0102030405060708");
    let cid_s = hex_bytes("a1a2a3a4a5a6a7a8");

    // Frame 1: client Initial carrying the ClientHello (ALPN "test" => no H3).
    let ch_body = client_hello_body(&random, "early.example", &["test"], &[0x1301], &[0x0304], &[]);
    let init_plain = crypto_frame(0, &hs_msg(1, &ch_body));
    let init = protect_long(
        0,
        0x00000001,
        &cid_c,
        &cid_s,
        0,
        2,
        init_plain,
        &initial_keys(&cid_c, true),
    );

    // Frame 2: client 0-RTT (long header packet type 1) with a STREAM frame.
    let early_keys = keys_from_secret(&c_early, AeadAlg::Aes128Gcm, V1_LABELS);
    let early_plain = stream_frame(0, b"early data");
    let early_pkt = protect_long(1, 0x00000001, &cid_c, &cid_s, 0, 2, early_plain, &early_keys);

    let cap = Capture::from_raw_with_options(
        "quic-0rtt".into(),
        vec![quic_frame(1, &init, true), quic_frame(2, &early_pkt, true)],
        &CaptureOptions {
            keylog: Some(keylog_text.clone()),
            ..Default::default()
        },
    );
    assert_invariants(&cap);

    let p1 = cap.frame(1).unwrap();
    assert_eq!(f_u64(p1, "quic.connection.number"), Some(0));
    assert_eq!(f_bool(p1, "quic.decrypted"), Some(true));

    let p2 = cap.frame(2).unwrap();
    assert_eq!(f_u64(p2, "quic.header.form"), Some(1));
    assert_eq!(f_u64(p2, "quic.long.packet_type"), Some(1));
    assert_eq!(f_str(p2, "quic.dcid"), Some("0102030405060708"));
    assert_eq!(f_str(p2, "quic.scid"), Some("a1a2a3a4a5a6a7a8"));
    assert_eq!(f_u64(p2, "quic.connection.number"), Some(0));
    assert_eq!(f_bool(p2, "quic.decrypted"), Some(true));
    assert_eq!(f_u64(p2, "quic.packet_number"), Some(0));
    assert_eq!(all_u64(p2, "quic.frame.type"), vec![0x0a]);
    // 0-RTT packets carry no Key Phase field.
    assert!(f_bool(p2, "quic.key_phase").is_none());

    // Without CLIENT_EARLY_TRAFFIC_SECRET the same packet stays undecrypted.
    let keylog_no_early = format!(
        "CLIENT_TRAFFIC_SECRET_0 {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
        random_hex,
        hex(&c_app),
        random_hex,
        hex(&s_app),
    );
    let cap2 = Capture::from_raw_with_options(
        "quic-0rtt-nokey".into(),
        vec![quic_frame(1, &init, true), quic_frame(2, &early_pkt, true)],
        &CaptureOptions {
            keylog: Some(keylog_no_early),
            ..Default::default()
        },
    );
    assert_invariants(&cap2);
    let p2b = cap2.frame(2).unwrap();
    assert_eq!(f_u64(p2b, "quic.long.packet_type"), Some(1));
    assert_eq!(f_bool(p2b, "quic.decrypted"), Some(false));
}

#[test]
fn quic_key_update_rotates_twice_per_direction_and_tolerates_reordering() {
    let random: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(0x10));
    let random_hex = hex(&random);
    let c_app = [0x33u8; 32];
    let s_app = [0x44u8; 32];
    let keylog_text = format!(
        "CLIENT_TRAFFIC_SECRET_0 {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
        random_hex,
        hex(&c_app),
        random_hex,
        hex(&s_app),
    );

    let cid_c = hex_bytes("0102030405060708");
    let cid_s = hex_bytes("a1a2a3a4a5a6a7a8");
    let cid_srv = hex_bytes("b1b2b3b4b5b6b7b8");

    // Frame 1: client Initial carrying the ClientHello.
    let ch_body = client_hello_body(&random, "ku.example", &["test"], &[0x1301], &[0x0304], &[]);
    let init_plain = crypto_frame(0, &hs_msg(1, &ch_body));
    let init = protect_long(
        0,
        0x00000001,
        &cid_c,
        &cid_s,
        0,
        2,
        init_plain,
        &initial_keys(&cid_c, true),
    );

    // Frame 2: server Handshake (undecryptable, no handshake secrets) that
    // registers the server's CID so later short-header packets resolve to the
    // same connection.
    let dummy_keys = keys_from_secret(&[0x77u8; 32], AeadAlg::Aes128Gcm, V1_LABELS);
    let hs_pkt = protect_long(2, 0x00000001, &cid_s, &cid_srv, 0, 2, vec![0x01], &dummy_keys);

    // Server direction generations 0, 1, 2 (key phase 0, 1, 0).
    let s0 = keys_from_secret(&s_app, AeadAlg::Aes128Gcm, V1_LABELS);
    let s0_hp = s0.hp.clone();
    let (s1_secret, s1) = updated_1rtt_keys(&s_app, &s0_hp);
    let (_s2_secret, s2) = updated_1rtt_keys(&s1_secret, &s0_hp);
    let srv0 = protect_short_phase(&cid_s, 1, 2, false, stream_frame(0, b"gen0"), &s0);
    let srv1 = protect_short_phase(&cid_s, 2, 2, true, stream_frame(0, b"gen1"), &s1);
    let srv2 = protect_short_phase(&cid_s, 4, 2, false, stream_frame(0, b"gen2"), &s2);
    // Reordered packet from generation 1 arriving after generation 2.
    let srv1_reordered = protect_short_phase(&cid_s, 3, 2, true, stream_frame(0, b"old1"), &s1);

    // Client direction generations 0, 1, 2 (key phase 0, 1, 0).
    let c0 = keys_from_secret(&c_app, AeadAlg::Aes128Gcm, V1_LABELS);
    let c0_hp = c0.hp.clone();
    let (c1_secret, c1) = updated_1rtt_keys(&c_app, &c0_hp);
    let (_c2_secret, c2) = updated_1rtt_keys(&c1_secret, &c0_hp);
    let cli0 = protect_short_phase(&cid_srv, 0, 2, false, stream_frame(0, b"c0"), &c0);
    let cli1 = protect_short_phase(&cid_srv, 1, 2, true, stream_frame(0, b"c1"), &c1);
    let cli2 = protect_short_phase(&cid_srv, 2, 2, false, stream_frame(0, b"c2"), &c2);

    let cap = Capture::from_raw_with_options(
        "quic-ku".into(),
        vec![
            quic_frame(1, &init, true),
            quic_frame(2, &hs_pkt, false),
            quic_frame(3, &srv0, false),
            quic_frame(4, &srv1, false),
            quic_frame(5, &srv2, false),
            quic_frame(6, &srv1_reordered, false),
            quic_frame(7, &cli0, true),
            quic_frame(8, &cli1, true),
            quic_frame(9, &cli2, true),
        ],
        &CaptureOptions {
            keylog: Some(keylog_text),
            ..Default::default()
        },
    );
    assert_invariants(&cap);

    let p1 = cap.frame(1).unwrap();
    assert_eq!(f_u64(p1, "quic.connection.number"), Some(0));
    assert_eq!(f_bool(p1, "quic.decrypted"), Some(true));

    // Each 1-RTT packet: decrypted, STREAM frame, expected packet number and
    // Key Phase bit.
    let expected: &[(u32, u64, bool)] = &[
        (3, 1, false),
        (4, 2, true),
        (5, 4, false),
        (6, 3, true),
        (7, 0, false),
        (8, 1, true),
        (9, 2, false),
    ];
    for &(frame_no, pn, phase) in expected {
        let p = cap.frame(frame_no).unwrap();
        assert_eq!(
            f_u64(p, "quic.connection.number"),
            Some(0),
            "frame {} connection",
            frame_no
        );
        assert_eq!(
            f_bool(p, "quic.decrypted"),
            Some(true),
            "frame {} decrypted",
            frame_no
        );
        assert_eq!(
            f_u64(p, "quic.packet_number"),
            Some(pn),
            "frame {} pn",
            frame_no
        );
        assert_eq!(
            f_bool(p, "quic.key_phase"),
            Some(phase),
            "frame {} key_phase",
            frame_no
        );
        assert_eq!(
            all_u64(p, "quic.frame.type"),
            vec![0x0a],
            "frame {} frame type",
            frame_no
        );
    }
    // Handshake packet carried no usable keys.
    let p2 = cap.frame(2).unwrap();
    assert_eq!(f_bool(p2, "quic.decrypted"), Some(false));
    assert!(f_bool(p2, "quic.key_phase").is_none());
}

#[test]
fn quic_key_update_does_not_advance_on_failed_decrypt() {
    // A packet with the wrong key material / phase must fail cleanly and not
    // corrupt the per-direction generation state.
    let random: [u8; 32] = [0x6bu8; 32];
    let random_hex = hex(&random);
    let s_app = [0x44u8; 32];
    let keylog_text = format!(
        "CLIENT_TRAFFIC_SECRET_0 {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
        random_hex,
        hex(&[0x33u8; 32]),
        random_hex,
        hex(&s_app),
    );
    let cid_c = hex_bytes("0102030405060708");
    let cid_s = hex_bytes("a1a2a3a4a5a6a7a8");
    let cid_srv = hex_bytes("b1b2b3b4b5b6b7b8");
    let ch_body = client_hello_body(&random, "ku2.example", &["test"], &[0x1301], &[0x0304], &[]);
    let init_plain = crypto_frame(0, &hs_msg(1, &ch_body));
    let init = protect_long(
        0,
        0x00000001,
        &cid_c,
        &cid_s,
        0,
        2,
        init_plain,
        &initial_keys(&cid_c, true),
    );
    let dummy_keys = keys_from_secret(&[0x77u8; 32], AeadAlg::Aes128Gcm, V1_LABELS);
    let hs_pkt = protect_long(2, 0x00000001, &cid_s, &cid_srv, 0, 2, vec![0x01], &dummy_keys);

    // Bogus key with phase bit set: decryption fails.
    let bogus = keys_from_secret(&[0xaa; 32], AeadAlg::Aes128Gcm, V1_LABELS);
    let bogus_pkt = protect_short_phase(&cid_s, 1, 2, true, stream_frame(0, b"bad"), &bogus);
    // Real gen-0 packet afterwards still decrypts with current keys.
    let s0 = keys_from_secret(&s_app, AeadAlg::Aes128Gcm, V1_LABELS);
    let good = protect_short_phase(&cid_s, 2, 2, false, stream_frame(0, b"ok"), &s0);

    let cap = Capture::from_raw_with_options(
        "quic-ku-fail".into(),
        vec![
            quic_frame(1, &init, true),
            quic_frame(2, &hs_pkt, false),
            quic_frame(3, &bogus_pkt, false),
            quic_frame(4, &good, false),
        ],
        &CaptureOptions {
            keylog: Some(keylog_text),
            ..Default::default()
        },
    );
    assert_invariants(&cap);
    let p3 = cap.frame(3).unwrap();
    assert_eq!(f_bool(p3, "quic.decrypted"), Some(false));
    assert!(f_bool(p3, "quic.key_phase").is_none());
    let p4 = cap.frame(4).unwrap();
    assert_eq!(f_bool(p4, "quic.decrypted"), Some(true));
    assert_eq!(f_bool(p4, "quic.key_phase"), Some(false));
    assert_eq!(f_u64(p4, "quic.packet_number"), Some(2));
}
