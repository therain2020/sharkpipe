//! AES-GCM (NIST SP 800-38D) with 96-bit nonces.

use crate::aes::Aes;

fn inc32(block: &mut [u8; 16]) {
    let c = u32::from_be_bytes([block[12], block[13], block[14], block[15]]).wrapping_add(1);
    block[12..16].copy_from_slice(&c.to_be_bytes());
}

fn ghash_mul(x: u128, h: u128) -> u128 {
    let mut z = 0u128;
    let mut v = h;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb == 1 {
            v ^= 0xe1000000000000000000000000000000u128;
        }
    }
    z
}

fn ghash_update(y: u128, h: u128, data: &[u8]) -> u128 {
    let mut y = y;
    for chunk in data.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(blk), h);
    }
    y
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
    let mut y = ghash_update(0, h, aad);
    y = ghash_update(y, h, ct);
    let mut lenblk = [0u8; 16];
    lenblk[..8].copy_from_slice(&((aad.len() as u64).wrapping_mul(8)).to_be_bytes());
    lenblk[8..].copy_from_slice(&((ct.len() as u64).wrapping_mul(8)).to_be_bytes());
    ghash_mul(y ^ u128::from_be_bytes(lenblk), h)
}

fn gctr(aes: &Aes, j0: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut ctr = *j0;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        inc32(&mut ctr);
        let ks = aes.encrypt_block(&ctr);
        for (i, b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

fn tag_for(aes: &Aes, h: u128, j0: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let s = ghash(h, aad, ct);
    let e = u128::from_be_bytes(aes.encrypt_block(j0));
    (s ^ e).to_be_bytes()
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

fn j0(nonce: &[u8; 12]) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..12].copy_from_slice(nonce);
    b[15] = 1;
    b
}

/// Returns ciphertext || 16-byte tag. Returns None if key is not 16 or 32 bytes.
pub fn seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    let aes = Aes::new(key)?;
    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let j = j0(nonce);
    let mut ct = gctr(&aes, &j, plaintext);
    let tag = tag_for(&aes, h, &j, aad, &ct);
    ct.extend_from_slice(&tag);
    Some(ct)
}

pub fn open(key: &[u8], nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Option<Vec<u8>> {
    let aes = Aes::new(key)?;
    if ct_and_tag.len() < 16 {
        return None;
    }
    let ct_len = ct_and_tag.len() - 16;
    let ct = &ct_and_tag[..ct_len];
    let tag = &ct_and_tag[ct_len..];
    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let j = j0(nonce);
    let expected = tag_for(&aes, h, &j, aad, ct);
    if !ct_eq(&expected, tag) {
        return None;
    }
    Some(gctr(&aes, &j, ct))
}
