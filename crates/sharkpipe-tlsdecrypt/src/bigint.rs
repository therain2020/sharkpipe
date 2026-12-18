//! Minimal unsigned big-integer arithmetic (little-endian `u32` limbs) with
//! Montgomery modular exponentiation, sufficient for RSA private-key operations.

use std::cmp::Ordering;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BigUint {
    /// Little-endian 32-bit limbs, normalized (no trailing zero limbs).
    limbs: Vec<u32>,
}

impl BigUint {
    pub fn zero() -> Self {
        BigUint { limbs: Vec::new() }
    }

    pub fn one() -> Self {
        BigUint { limbs: vec![1] }
    }

    pub fn from_u64(v: u64) -> Self {
        let mut l = vec![v as u32];
        if v >> 32 != 0 {
            l.push((v >> 32) as u32);
        }
        Self::from_limbs(l)
    }

    pub fn from_limbs(mut l: Vec<u32>) -> Self {
        while l.last() == Some(&0) {
            l.pop();
        }
        BigUint { limbs: l }
    }

    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut l = Vec::with_capacity((bytes.len() + 3) / 4);
        let mut i = bytes.len();
        while i > 0 {
            let start = i.saturating_sub(4);
            let mut v = 0u32;
            for &b in &bytes[start..i] {
                v = (v << 8) | b as u32;
            }
            l.push(v);
            i = start;
        }
        Self::from_limbs(l)
    }

    /// Big-endian encoding into exactly `len` bytes. Returns None if the value
    /// does not fit in `len` bytes.
    pub fn to_be_bytes(&self, len: usize) -> Option<Vec<u8>> {
        let mut out = vec![0u8; len];
        for (idx, &limb) in self.limbs.iter().enumerate() {
            for b in 0..4 {
                let byte = ((limb >> (8 * b)) & 0xff) as u8;
                let pos_from_right = idx * 4 + b;
                if pos_from_right < len {
                    out[len - 1 - pos_from_right] = byte;
                } else if byte != 0 {
                    return None;
                }
            }
        }
        Some(out)
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub fn is_odd(&self) -> bool {
        self.limbs.first().map(|l| l & 1 == 1).unwrap_or(false)
    }

    pub fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    pub fn bit(&self, i: usize) -> bool {
        (self.limbs.get(i / 32).copied().unwrap_or(0) >> (i % 32)) & 1 == 1
    }

    fn shl1(&self) -> Self {
        let mut out = Vec::with_capacity(self.limbs.len() + 1);
        let mut carry = 0u32;
        for &l in &self.limbs {
            out.push((l << 1) | carry);
            carry = l >> 31;
        }
        if carry != 0 {
            out.push(carry);
        }
        Self::from_limbs(out)
    }

    pub fn add(&self, other: &Self) -> Self {
        let n = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u64;
        for i in 0..n {
            let s = self.limbs.get(i).copied().unwrap_or(0) as u64
                + other.limbs.get(i).copied().unwrap_or(0) as u64
                + carry;
            out.push(s as u32);
            carry = s >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        Self::from_limbs(out)
    }

    /// `self - other`, assuming `self >= other`.
    pub fn sub(&self, other: &Self) -> Self {
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as i64;
            let b = other.limbs.get(i).copied().unwrap_or(0) as i64;
            let mut d = a - b - borrow;
            if d < 0 {
                d += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(d as u32);
        }
        Self::from_limbs(out)
    }

    pub fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for i in 0..self.limbs.len() {
            let ai = self.limbs[i] as u64;
            let mut carry = 0u64;
            for j in 0..other.limbs.len() {
                let s = out[i + j] as u64 + ai * other.limbs[j] as u64 + carry;
                out[i + j] = s as u32;
                carry = s >> 32;
            }
            let mut k = i + other.limbs.len();
            while carry != 0 {
                if k >= out.len() {
                    out.push(carry as u32);
                    break;
                }
                let s = out[k] as u64 + carry;
                out[k] = s as u32;
                carry = s >> 32;
                k += 1;
            }
        }
        Self::from_limbs(out)
    }

    /// Remainder by binary long division. `m` must be non-zero.
    pub fn rem(&self, m: &Self) -> Self {
        if m.is_zero() {
            return Self::zero();
        }
        if self < m {
            return self.clone();
        }
        let bl = self.bit_len();
        let mut r = Self::zero();
        for i in (0..bl).rev() {
            r = r.shl1();
            if self.bit(i) {
                r = r.add(&Self::one());
            }
            if &r >= m {
                r = r.sub(m);
            }
        }
        r
    }

    fn padded(&self, k: usize) -> Vec<u32> {
        let mut v = self.limbs.clone();
        v.resize(k, 0);
        v
    }

    /// `self ^ exp mod m`. Uses Montgomery multiplication for odd moduli.
    pub fn modpow(&self, exp: &Self, m: &Self) -> Self {
        if m.is_zero() || m == &Self::one() {
            return Self::zero();
        }
        if exp.is_zero() {
            return Self::one();
        }
        let base = self.rem(m);
        if !m.is_odd() {
            let mut acc = Self::one();
            let mut b = base;
            for i in 0..exp.bit_len() {
                if exp.bit(i) {
                    acc = acc.mul(&b).rem(m);
                }
                b = b.mul(&b).rem(m);
            }
            return acc.rem(m);
        }
        let n = &m.limbs;
        let k = n.len();
        let n0inv = inv_mod_2_32(n[0]).wrapping_neg();
        let r2 = r2_mod(n);
        let base_mont = mont_mul(&base.padded(k), &r2, n, n0inv);
        let mut one = vec![0u32; k];
        one[0] = 1;
        let mut acc = mont_mul(&one, &r2, n, n0inv);
        let bl = exp.bit_len();
        for i in (0..bl).rev() {
            acc = mont_mul(&acc, &acc, n, n0inv);
            if exp.bit(i) {
                acc = mont_mul(&acc, &base_mont, n, n0inv);
            }
        }
        let res = mont_mul(&acc, &one, n, n0inv);
        Self::from_limbs(res)
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for i in (0..self.limbs.len()).rev() {
            match self.limbs[i].cmp(&other.limbs[i]) {
                Ordering::Equal => continue,
                o => return o,
            }
        }
        Ordering::Equal
    }
}

/// Multiplicative inverse of an odd number modulo 2^32 (Newton iteration).
fn inv_mod_2_32(a: u32) -> u32 {
    let mut x = 1u32;
    for _ in 0..5 {
        x = x.wrapping_mul(2u32.wrapping_sub(a.wrapping_mul(x)));
    }
    debug_assert_eq!(a.wrapping_mul(x), 1);
    x
}

/// 2^(2*32*k) mod n, where `n` has `k` limbs and is odd.
fn r2_mod(n: &[u32]) -> Vec<u32> {
    let n_big = BigUint::from_limbs(n.to_vec());
    let mut x = BigUint::one();
    for _ in 0..(2 * 32 * n.len()) {
        x = x.shl1();
        if x >= n_big {
            x = x.sub(&n_big);
        }
    }
    x.padded(n.len())
}

/// CIOS Montgomery multiplication: returns (a * b * R^-1) mod n as `k` limbs.
/// `a` and `b` must be `k` limbs each and < n.
fn mont_mul(a: &[u32], b: &[u32], n: &[u32], n0inv: u32) -> Vec<u32> {
    let k = n.len();
    let mask = 0xffff_ffffu64;
    let mut t = vec![0u64; k + 2];
    for i in 0..k {
        let ai = *a.get(i).unwrap_or(&0) as u64;
        let mut carry: u64 = 0;
        for j in 0..k {
            let bj = *b.get(j).unwrap_or(&0) as u64;
            let s = t[j] + ai * bj + carry;
            t[j] = s & mask;
            carry = s >> 32;
        }
        let s = t[k] + carry;
        t[k] = s & mask;
        t[k + 1] = s >> 32;

        let m = ((t[0] & mask) as u32).wrapping_mul(n0inv) as u64;
        let s = t[0] + m * n[0] as u64;
        let mut c2: u64 = s >> 32;
        for j in 1..k {
            let s = t[j] + m * n[j] as u64 + c2;
            t[j - 1] = s & mask;
            c2 = s >> 32;
        }
        let s = t[k] + c2;
        t[k - 1] = s & mask;
        t[k] = t[k + 1] + (s >> 32);
        t[k + 1] = 0;
    }
    debug_assert!(t[k] <= 1);
    let mut ge = true;
    if t[k] == 0 {
        for j in (0..k).rev() {
            let tj = t[j] as u32;
            if tj > n[j] {
                ge = true;
                break;
            }
            if tj < n[j] {
                ge = false;
                break;
            }
        }
    }
    if ge {
        let mut borrow = 0i64;
        for j in 0..k {
            let mut d = t[j] as i64 - n[j] as i64 - borrow;
            if d < 0 {
                d += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            t[j] = d as u64;
        }
    }
    (0..k).map(|j| t[j] as u32).collect()
}
