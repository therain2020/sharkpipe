//! AES-128 / AES-192 / AES-256 block cipher (FIPS 197), encrypt + decrypt.

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u32;
    while e > 0 {
        if e & 1 != 0 {
            r = gf_mul(r, base);
        }
        base = gf_mul(base, base);
        e >>= 1;
    }
    r
}

fn xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
}

fn make_sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    for i in 0..256 {
        let x = gf_inv(i as u8);
        s[i] = x
            ^ x.rotate_left(1)
            ^ x.rotate_left(2)
            ^ x.rotate_left(3)
            ^ x.rotate_left(4)
            ^ 0x63;
    }
    s
}

pub struct Aes {
    sbox: [u8; 256],
    inv_sbox: [u8; 256],
    rk: Vec<u8>,
    rounds: usize,
}

impl Aes {
    /// `key` must be 16, 24 or 32 bytes. Returns None otherwise.
    pub fn new(key: &[u8]) -> Option<Aes> {
        let (nk, rounds) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6usize, 12usize),
            32 => (8usize, 14usize),
            _ => return None,
        };
        let sbox = make_sbox();
        let mut inv_sbox = [0u8; 256];
        for (i, &s) in sbox.iter().enumerate() {
            inv_sbox[s as usize] = i as u8;
        }
        let total_words = 4 * (rounds + 1);
        let mut w = vec![0u8; total_words * 4];
        w[..key.len()].copy_from_slice(key);
        let mut rcon: u8 = 0x01;
        for i in nk..total_words {
            let prev = 4 * (i - 1);
            let mut temp = [w[prev], w[prev + 1], w[prev + 2], w[prev + 3]];
            if i % nk == 0 {
                temp = [temp[1], temp[2], temp[3], temp[0]];
                for t in temp.iter_mut() {
                    *t = sbox[*t as usize];
                }
                temp[0] ^= rcon;
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                for t in temp.iter_mut() {
                    *t = sbox[*t as usize];
                }
            }
            let base = 4 * (i - nk);
            for j in 0..4 {
                w[4 * i + j] = w[base + j] ^ temp[j];
            }
        }
        Some(Aes {
            sbox,
            inv_sbox,
            rk: w,
            rounds,
        })
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        for i in 0..16 {
            s[i] ^= self.rk[i];
        }
        for r in 1..=self.rounds {
            for b in s.iter_mut() {
                *b = self.sbox[*b as usize];
            }
            let t = s;
            for c in 0..4 {
                for row in 0..4 {
                    s[4 * c + row] = t[4 * ((c + row) & 3) + row];
                }
            }
            if r < self.rounds {
                for c in 0..4 {
                    let i = 4 * c;
                    let a0 = s[i];
                    let a1 = s[i + 1];
                    let a2 = s[i + 2];
                    let a3 = s[i + 3];
                    let x = a0 ^ a1 ^ a2 ^ a3;
                    s[i] = a0 ^ x ^ xtime(a0 ^ a1);
                    s[i + 1] = a1 ^ x ^ xtime(a1 ^ a2);
                    s[i + 2] = a2 ^ x ^ xtime(a2 ^ a3);
                    s[i + 3] = a3 ^ x ^ xtime(a3 ^ a0);
                }
            }
            let off = r * 16;
            for i in 0..16 {
                s[i] ^= self.rk[off + i];
            }
        }
        s
    }

    fn inv_shift_rows(s: &mut [u8; 16]) {
        let t = *s;
        for c in 0..4 {
            for row in 0..4 {
                s[4 * c + row] = t[4 * ((c + 4 - row) & 3) + row];
            }
        }
    }

    fn inv_sub_bytes(s: &mut [u8; 16], inv_sbox: &[u8; 256]) {
        for b in s.iter_mut() {
            *b = inv_sbox[*b as usize];
        }
    }

    fn inv_mix_columns(s: &mut [u8; 16]) {
        for c in 0..4 {
            let i = 4 * c;
            let a0 = s[i];
            let a1 = s[i + 1];
            let a2 = s[i + 2];
            let a3 = s[i + 3];
            s[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
            s[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
            s[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
            s[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
        }
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        let off = self.rounds * 16;
        for i in 0..16 {
            s[i] ^= self.rk[off + i];
        }
        for r in (1..self.rounds).rev() {
            Self::inv_shift_rows(&mut s);
            Self::inv_sub_bytes(&mut s, &self.inv_sbox);
            let off = r * 16;
            for i in 0..16 {
                s[i] ^= self.rk[off + i];
            }
            Self::inv_mix_columns(&mut s);
        }
        Self::inv_shift_rows(&mut s);
        Self::inv_sub_bytes(&mut s, &self.inv_sbox);
        for i in 0..16 {
            s[i] ^= self.rk[i];
        }
        s
    }
}
