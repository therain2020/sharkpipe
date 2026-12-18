//! AES-CBC mode and TLS 1.1/1.2 record protection (MAC-then-encrypt, explicit IV).

use crate::aes::Aes;
use crate::hmac::{hmac, hmac_sha1};
use crate::HashAlg;

/// Record MAC hash used by TLS 1.1/1.2 CBC cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacAlg {
    Sha1,
    Sha256,
    Sha384,
}

impl MacAlg {
    pub fn len(self) -> usize {
        match self {
            MacAlg::Sha1 => 20,
            MacAlg::Sha256 => 32,
            MacAlg::Sha384 => 48,
        }
    }

    pub fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            MacAlg::Sha1 => hmac_sha1(key, data),
            MacAlg::Sha256 => hmac(HashAlg::Sha256, key, data),
            MacAlg::Sha384 => hmac(HashAlg::Sha384, key, data),
        }
    }
}

/// Raw AES-CBC encryption. `plaintext` must be a multiple of 16 bytes.
/// Returns `None` for a bad key length (not 16/24/32) or non-block-aligned input.
pub fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Option<Vec<u8>> {
    if plaintext.len() % 16 != 0 {
        return None;
    }
    let aes = Aes::new(key)?;
    let mut prev = *iv;
    let mut out = Vec::with_capacity(plaintext.len());
    for chunk in plaintext.chunks_exact(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        let ct = aes.encrypt_block(&block);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    Some(out)
}

/// Raw AES-CBC decryption. `ciphertext` must be a multiple of 16 bytes.
pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.len() % 16 != 0 {
        return None;
    }
    let aes = Aes::new(key)?;
    let mut prev = *iv;
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        let pt = aes.decrypt_block(&block);
        for i in 0..16 {
            out.push(pt[i] ^ prev[i]);
        }
        prev = block;
    }
    Some(out)
}

/// TLS CBC record MAC: HMAC(mac_key, seq(8) || type(1) || version(2) || length(2) || plaintext).
pub fn tls_cbc_mac(
    mac: MacAlg,
    mac_key: &[u8],
    seq: u64,
    ctype: u8,
    version: u16,
    plaintext: &[u8],
) -> Vec<u8> {
    let mut inp = Vec::with_capacity(13 + plaintext.len());
    inp.extend_from_slice(&seq.to_be_bytes());
    inp.push(ctype);
    inp.extend_from_slice(&version.to_be_bytes());
    inp.extend_from_slice(&(plaintext.len() as u16).to_be_bytes());
    inp.extend_from_slice(plaintext);
    mac.hmac(mac_key, &inp)
}

/// Encrypt one TLS 1.1/1.2 CBC record payload (explicit IV || ciphertext).
/// The returned bytes are the record fragment (to be framed with type/version/length).
#[allow(clippy::too_many_arguments)]
pub fn tls_cbc_encrypt(
    mac: MacAlg,
    mac_key: &[u8],
    key: &[u8],
    seq: u64,
    ctype: u8,
    version: u16,
    plaintext: &[u8],
    explicit_iv: &[u8; 16],
) -> Option<Vec<u8>> {
    if plaintext.len() + mac.len() > u16::MAX as usize {
        return None;
    }
    let m = tls_cbc_mac(mac, mac_key, seq, ctype, version, plaintext);
    let mut data = Vec::with_capacity(plaintext.len() + m.len() + 16);
    data.extend_from_slice(plaintext);
    data.extend_from_slice(&m);
    let pad_len = 15 - (data.len() % 16);
    data.resize(data.len() + pad_len + 1, pad_len as u8);
    let ct = aes_cbc_encrypt(key, explicit_iv, &data)?;
    let mut out = Vec::with_capacity(16 + ct.len());
    out.extend_from_slice(explicit_iv);
    out.extend_from_slice(&ct);
    Some(out)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

/// Decrypt one TLS 1.1/1.2 CBC record payload (explicit IV || ciphertext).
/// Verifies padding and MAC; returns the plaintext fragment (without MAC/padding) on success.
/// Returns `None` on any padding/MAC/key error.
#[allow(clippy::too_many_arguments)]
pub fn tls_cbc_decrypt(
    mac: MacAlg,
    mac_key: &[u8],
    key: &[u8],
    seq: u64,
    ctype: u8,
    version: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let mac_len = mac.len();
    if payload.len() < 16 + 16 {
        return None;
    }
    let (iv_slice, ct) = payload.split_at(16);
    if ct.len() % 16 != 0 {
        return None;
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(iv_slice);
    let mut pt = aes_cbc_decrypt(key, &iv, ct)?;
    if pt.is_empty() {
        return None;
    }
    let pad = *pt.last().unwrap() as usize;
    if pad + 1 > pt.len() {
        return None;
    }
    let pad_start = pt.len() - (pad + 1);
    if pt[pad_start..].iter().any(|&b| b as usize != pad) {
        return None;
    }
    pt.truncate(pad_start);
    if pt.len() < mac_len {
        return None;
    }
    let content_len = pt.len() - mac_len;
    let (content, given_mac) = pt.split_at(content_len);
    let expected = tls_cbc_mac(mac, mac_key, seq, ctype, version, content);
    if !ct_eq(&expected, given_mac) {
        return None;
    }
    Some(content.to_vec())
}
