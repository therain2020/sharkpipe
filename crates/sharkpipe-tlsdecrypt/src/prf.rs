//! TLS 1.2 PRF (RFC 5246 section 5) and key derivation helpers.

use crate::hmac::hmac;
use crate::{AeadAlg, HashAlg};

pub fn tls12_prf(hash: HashAlg, secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(len + hash.output_len());
    let mut a = hmac(hash, secret, &label_seed); // A(1)
    let mut msg = Vec::with_capacity(hash.output_len() + label_seed.len());
    while out.len() < len {
        msg.clear();
        msg.extend_from_slice(&a);
        msg.extend_from_slice(&label_seed);
        out.extend_from_slice(&hmac(hash, secret, &msg));
        a = hmac(hash, secret, &a);
    }
    out.truncate(len);
    out
}

/// key_block = PRF(master, "key expansion", server_random || client_random, len)
pub fn tls12_key_block(
    hash: HashAlg,
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut seed = Vec::with_capacity(server_random.len() + client_random.len());
    seed.extend_from_slice(server_random);
    seed.extend_from_slice(client_random);
    tls12_prf(hash, master_secret, b"key expansion", &seed, len)
}

/// Derive (write_mac_key, write_key) for one side from the TLS 1.2 master secret for
/// a CBC cipher suite (TLS 1.1/1.2: no fixed IV in the key block; the explicit IV is
/// carried in each record).
/// key_block = client_write_MAC_key || server_write_MAC_key || client_write_key || server_write_key
#[allow(clippy::too_many_arguments)]
pub fn derive_tls12_cbc_keys(
    hash: HashAlg,
    key_len: usize,
    mac_len: usize,
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    is_client: bool,
) -> (Vec<u8>, Vec<u8>) {
    let key_block = tls12_key_block(
        hash,
        master_secret,
        client_random,
        server_random,
        2 * mac_len + 2 * key_len,
    );
    let (mac_off, key_off) = if is_client {
        (0, 2 * mac_len)
    } else {
        (mac_len, 2 * mac_len + key_len)
    };
    (
        key_block[mac_off..mac_off + mac_len].to_vec(),
        key_block[key_off..key_off + key_len].to_vec(),
    )
}

/// Derive (write_key, write_iv) for one side from the TLS 1.2 master secret.
/// key_block = client_write_key || server_write_key || client_write_IV || server_write_IV
/// (AEAD suites have mac_key_len 0). IV length: AES-GCM -> 4 bytes; ChaCha20-Poly1305 -> 12 bytes.
pub fn derive_tls12_key_iv(
    hash: HashAlg,
    alg: AeadAlg,
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    is_client: bool,
) -> (Vec<u8>, Vec<u8>) {
    let key_len = alg.key_len();
    let iv_len = match alg {
        AeadAlg::Aes128Gcm | AeadAlg::Aes256Gcm => 4,
        AeadAlg::ChaCha20Poly1305 => 12,
    };
    let key_block = tls12_key_block(hash, master_secret, client_random, server_random, 2 * (key_len + iv_len));
    let (key_off, iv_off) = if is_client {
        (0, 2 * key_len)
    } else {
        (key_len, 2 * key_len + iv_len)
    };
    (
        key_block[key_off..key_off + key_len].to_vec(),
        key_block[iv_off..iv_off + iv_len].to_vec(),
    )
}
