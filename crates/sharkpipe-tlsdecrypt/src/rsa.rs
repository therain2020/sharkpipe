//! Zero-dependency RSA private key parsing (PEM/DER, PKCS#1 + unencrypted PKCS#8)
//! and PKCS#1 v1.5 decryption for TLS RSA key exchange.

use crate::bigint::BigUint;

/// RSA private key (PKCS#1 RSAPrivateKey fields, plus CRT components).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPrivateKey {
    pub n: BigUint,
    pub e: BigUint,
    pub d: BigUint,
    pub p: BigUint,
    pub q: BigUint,
    pub dp: BigUint,
    pub dq: BigUint,
    pub qinv: BigUint,
}

// ---------------------------------------------------------------- minimal DER

/// Read one TLV at `pos`: returns (tag, value, next_pos). Definite length only.
fn read_tlv<'a>(data: &'a [u8], pos: usize) -> Option<(u8, &'a [u8], usize)> {
    let tag = *data.get(pos)?;
    let len_byte = *data.get(pos + 1)?;
    let (len, hdr) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | *data.get(pos + 2 + i)? as usize;
        }
        (l, 2 + n)
    };
    let start = pos + hdr;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, &data[start..end], end))
}

const RSA_ENCRYPTION_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

fn parse_pkcs1(der: &[u8]) -> Option<RsaPrivateKey> {
    let (tag, body, _) = read_tlv(der, 0)?;
    if tag != 0x30 {
        return None;
    }
    let mut pos = 0usize;
    let mut ints: Vec<BigUint> = Vec::new();
    while pos < body.len() && ints.len() < 9 {
        let (t, v, next) = read_tlv(body, pos)?;
        if t != 0x02 {
            return None;
        }
        ints.push(BigUint::from_be_bytes(v));
        pos = next;
    }
    if ints.len() < 9 {
        return None;
    }
    // version 0 (two-prime) or 1 (multi-prime, unsupported)
    if ints[0] > BigUint::from_u64(1) {
        return None;
    }
    Some(RsaPrivateKey {
        n: ints[1].clone(),
        e: ints[2].clone(),
        d: ints[3].clone(),
        p: ints[4].clone(),
        q: ints[5].clone(),
        dp: ints[6].clone(),
        dq: ints[7].clone(),
        qinv: ints[8].clone(),
    })
}

fn parse_pkcs8(der: &[u8]) -> Option<RsaPrivateKey> {
    let (tag, body, _) = read_tlv(der, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (t1, _v1, p1) = read_tlv(body, 0)?;
    if t1 != 0x02 {
        return None; // version INTEGER
    }
    let (t2, v2, p2) = read_tlv(body, p1)?;
    if t2 != 0x30 {
        return None; // AlgorithmIdentifier SEQUENCE
    }
    let (t3, v3, _) = read_tlv(body, p2)?;
    if t3 != 0x04 {
        return None; // privateKey OCTET STRING
    }
    let (to, vo, _) = read_tlv(v2, 0)?;
    if to != 0x06 || vo != RSA_ENCRYPTION_OID {
        return None; // not rsaEncryption
    }
    parse_pkcs1(v3)
}

// ---------------------------------------------------------------- base64 / PEM

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut quad = [0u8; 4];
    let mut n = 0usize;
    let mut pad = 0usize;
    for &c in s.as_bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            pad += 1;
            quad[n] = 0;
            n += 1;
        } else {
            if pad > 0 {
                return None;
            }
            quad[n] = val(c)?;
            n += 1;
        }
        if n == 4 {
            let v = ((quad[0] as u32) << 18)
                | ((quad[1] as u32) << 12)
                | ((quad[2] as u32) << 6)
                | quad[3] as u32;
            out.push((v >> 16) as u8);
            if pad < 2 {
                out.push((v >> 8) as u8);
            }
            if pad < 1 {
                out.push(v as u8);
            }
            n = 0;
            pad = 0;
        }
    }
    if n != 0 {
        return None;
    }
    Some(out)
}

/// Extract DER bytes from a PEM block. Only unencrypted PKCS#1 (`RSA PRIVATE KEY`)
/// and PKCS#8 (`PRIVATE KEY`) blocks are accepted.
fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    if pem.contains("ENCRYPTED") {
        return None;
    }
    let mut label: Option<String> = None;
    let mut b64 = String::new();
    for line in pem.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN ") && l.ends_with("-----") {
            let name = l[11..l.len() - 5].trim().to_string();
            if name.contains("ENCRYPTED") {
                return None;
            }
            label = Some(name);
            continue;
        }
        if l.starts_with("-----END ") {
            break;
        }
        if label.is_some() {
            if l.starts_with("Proc-Type") || l.starts_with("DEK-Info") {
                return None;
            }
            if l.contains(':') || l.starts_with("-----") {
                continue;
            }
            b64.push_str(l);
        }
    }
    let label = label?;
    if !matches!(label.as_str(), "RSA PRIVATE KEY" | "PRIVATE KEY") {
        return None;
    }
    base64_decode(&b64)
}

impl RsaPrivateKey {
    /// Parse a DER-encoded PKCS#1 RSAPrivateKey or unencrypted PKCS#8 PrivateKeyInfo.
    pub fn from_der(der: &[u8]) -> Option<RsaPrivateKey> {
        let (tag, body, _) = read_tlv(der, 0)?;
        if tag != 0x30 {
            return None;
        }
        let (t1, _, p1) = read_tlv(body, 0)?;
        if t1 != 0x02 {
            return None;
        }
        let (t2, _, _) = read_tlv(body, p1)?;
        if t2 == 0x30 {
            parse_pkcs8(der)
        } else if t2 == 0x02 {
            parse_pkcs1(der)
        } else {
            None
        }
    }

    /// Parse an unencrypted PEM private key (`BEGIN RSA PRIVATE KEY` PKCS#1 or
    /// `BEGIN PRIVATE KEY` PKCS#8). Returns None for encrypted or unsupported keys.
    pub fn from_pem(pem: &str) -> Option<RsaPrivateKey> {
        let der = pem_to_der(pem)?;
        Self::from_der(&der)
    }

    /// Modulus length in bytes.
    pub fn modulus_len(&self) -> usize {
        (self.n.bit_len() + 7) / 8
    }

    /// Raw private operation: `ct^d mod n`, zero-padded to the modulus length.
    pub fn private_decrypt_raw(&self, ct: &[u8]) -> Option<Vec<u8>> {
        let k = self.modulus_len();
        if k == 0 || ct.len() > k {
            return None;
        }
        let c = BigUint::from_be_bytes(ct);
        if c >= self.n {
            return None;
        }
        let m = c.modpow(&self.d, &self.n);
        m.to_be_bytes(k)
    }

    /// PKCS#1 v1.5 decryption (type 2 block: `00 02 PS 00 M`), returns `M`.
    pub fn decrypt_pkcs1_v15(&self, ct: &[u8]) -> Option<Vec<u8>> {
        let k = self.modulus_len();
        if k < 11 {
            return None;
        }
        let em = self.private_decrypt_raw(ct)?;
        if em.len() != k || em[0] != 0x00 || em[1] != 0x02 {
            return None;
        }
        let mut sep = None;
        for (i, &b) in em.iter().enumerate().skip(2) {
            if b == 0x00 {
                sep = Some(i);
                break;
            }
        }
        let sep = sep?;
        if sep < 10 {
            return None; // padding string must be at least 8 bytes
        }
        Some(em[sep + 1..].to_vec())
    }

    /// PKCS#1 v1.5 encryption with the public exponent (deterministic 0xff padding).
    /// Primarily useful for tests and re-encryption checks.
    pub fn encrypt_pkcs1_v15(&self, msg: &[u8]) -> Option<Vec<u8>> {
        let k = self.modulus_len();
        if k < 11 || msg.len() + 11 > k {
            return None;
        }
        let ps_len = k - msg.len() - 3;
        let mut em = Vec::with_capacity(k);
        em.push(0x00);
        em.push(0x02);
        em.extend(std::iter::repeat(0xffu8).take(ps_len));
        em.push(0x00);
        em.extend_from_slice(msg);
        let m = BigUint::from_be_bytes(&em);
        let c = m.modpow(&self.e, &self.n);
        c.to_be_bytes(k)
    }
}
