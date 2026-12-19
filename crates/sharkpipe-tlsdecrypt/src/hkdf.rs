//! HKDF (RFC 5869) and TLS 1.3 HKDF-Expand-Label (RFC 8446 section 7.1).

use crate::hmac::hmac;
use crate::HashAlg;

pub fn hkdf_extract(hash: HashAlg, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if salt.is_empty() {
        let zeros = vec![0u8; hash.output_len()];
        hmac(hash, &zeros, ikm)
    } else {
        hmac(hash, salt, ikm)
    }
}

pub fn hkdf_expand(hash: HashAlg, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let hash_len = hash.output_len();
    let max = hash_len * 255;
    let len = len.min(max);
    if len == 0 {
        return Vec::new();
    }
    let n = (len + hash_len - 1) / hash_len;
    let mut okm = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut msg = Vec::with_capacity(hash_len + info.len() + 1);
    for i in 1..=n {
        msg.clear();
        msg.extend_from_slice(&t);
        msg.extend_from_slice(info);
        msg.push(i as u8);
        t = hmac(hash, prk, &msg);
        okm.extend_from_slice(&t);
    }
    okm.truncate(len);
    okm
}

/// TLS 1.3 HKDF-Expand-Label:
/// HkdfLabel = struct { uint16 length; opaque label<7..255> = "tls13 " + label; opaque context<0..255>; }
pub fn hkdf_expand_label(
    hash: HashAlg,
    secret: &[u8],
    label: &str,
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let full_label = format!("tls13 {}", label);
    let label_bytes = &full_label.as_bytes()[..full_label.len().min(255)];
    let context = &context[..context.len().min(255)];
    let mut info = Vec::with_capacity(2 + 1 + label_bytes.len() + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(label_bytes.len() as u8);
    info.extend_from_slice(label_bytes);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(hash, secret, &info, len)
}

/// QUIC key update (RFC 9001 section 6.1):
/// secret_{N+1} = HKDF-Expand-Label(secret_N, "quic ku", "", Hash.length).
pub fn quic_ku_secret(hash: HashAlg, secret: &[u8]) -> Vec<u8> {
    let len = match hash {
        HashAlg::Sha256 => 32,
        HashAlg::Sha384 => 48,
    };
    hkdf_expand_label(hash, secret, "quic ku", &[], len)
}

/// TLS 1.3 traffic-secret -> (key, iv).
pub fn tls13_key_iv(hash: HashAlg, secret: &[u8], key_len: usize) -> (Vec<u8>, [u8; 12]) {
    let key = hkdf_expand_label(hash, secret, "key", &[], key_len);
    let iv_vec = hkdf_expand_label(hash, secret, "iv", &[], 12);
    let mut iv = [0u8; 12];
    let n = iv_vec.len().min(12);
    iv[..n].copy_from_slice(&iv_vec[..n]);
    (key, iv)
}
