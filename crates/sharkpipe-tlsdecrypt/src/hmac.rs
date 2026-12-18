//! HMAC per RFC 2104 over SHA-256 / SHA-384.

use crate::HashAlg;

fn block_len(hash: HashAlg) -> usize {
    match hash {
        HashAlg::Sha256 => 64,
        HashAlg::Sha384 => 128,
    }
}

pub fn hmac(hash: HashAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    let bs = block_len(hash);
    let mut k = if key.len() > bs {
        hash.digest(key)
    } else {
        key.to_vec()
    };
    k.resize(bs, 0);

    let mut inner = Vec::with_capacity(bs + data.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = hash.digest(&inner);

    let mut outer = Vec::with_capacity(bs + inner_hash.len());
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    hash.digest(&outer)
}
