//! ChaCha20 and ChaCha20-Poly1305 AEAD (RFC 8439).

use crate::poly1305;

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] =
            u32::from_le_bytes([nonce[4 * i], nonce[4 * i + 1], nonce[4 * i + 2], nonce[4 * i + 3]]);
    }
    let mut w = state;
    for _ in 0..10 {
        quarter_round(&mut w, 0, 4, 8, 12);
        quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14);
        quarter_round(&mut w, 3, 7, 11, 15);
        quarter_round(&mut w, 0, 5, 10, 15);
        quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13);
        quarter_round(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = w[i].wrapping_add(state[i]);
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn xor_stream(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut ctr = counter;
    for chunk in data.chunks(64) {
        let ks = block(key, ctr, nonce);
        for (i, b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        ctr = ctr.wrapping_add(1);
    }
    out
}

fn pad16(buf: &mut Vec<u8>, len: usize) {
    let rem = len % 16;
    if rem != 0 {
        buf.extend(std::iter::repeat(0u8).take(16 - rem));
    }
}

fn poly_input(aad: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(aad.len() + 16 + ct.len() + 16 + 16);
    buf.extend_from_slice(aad);
    pad16(&mut buf, aad.len());
    buf.extend_from_slice(ct);
    pad16(&mut buf, ct.len());
    buf.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    buf.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    buf
}

fn poly_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let b = block(key, 0, nonce);
    let mut k = [0u8; 32];
    k.copy_from_slice(&b[..32]);
    k
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Returns ciphertext || 16-byte tag. Empty Vec if key length != 32.
pub fn aead_seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    if key.len() != 32 {
        return Vec::new();
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(key);
    let pk = poly_key(&k, nonce);
    let ct = xor_stream(&k, 1, nonce, plaintext);
    let tag = poly1305::mac(&pk, &poly_input(aad, &ct));
    let mut out = ct;
    out.extend_from_slice(&tag);
    out
}

pub fn aead_open(key: &[u8], nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Option<Vec<u8>> {
    if key.len() != 32 || ct_and_tag.len() < 16 {
        return None;
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(key);
    let ct_len = ct_and_tag.len() - 16;
    let ct = &ct_and_tag[..ct_len];
    let tag = &ct_and_tag[ct_len..];
    let pk = poly_key(&k, nonce);
    let expected = poly1305::mac(&pk, &poly_input(aad, ct));
    if !ct_eq(&expected, tag) {
        return None;
    }
    Some(xor_stream(&k, 1, nonce, ct))
}
