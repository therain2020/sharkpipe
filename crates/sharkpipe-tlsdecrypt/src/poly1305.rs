//! Poly1305 (RFC 8439 section 2.5), 26-bit limb implementation.

fn le32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

fn blocks(h: &mut [u32; 5], data: &[u8], hibit: u32, r: &[u32; 5]) {
    let r0 = r[0];
    let r1 = r[1];
    let r2 = r[2];
    let r3 = r[3];
    let r4 = r[4];
    let s1 = r1.wrapping_mul(5);
    let s2 = r2.wrapping_mul(5);
    let s3 = r3.wrapping_mul(5);
    let s4 = r4.wrapping_mul(5);

    let mut h0 = h[0];
    let mut h1 = h[1];
    let mut h2 = h[2];
    let mut h3 = h[3];
    let mut h4 = h[4];

    for m in data.chunks_exact(16) {
        h0 += le32(&m[0..]) & 0x3ffffff;
        h1 += (le32(&m[3..]) >> 2) & 0x3ffffff;
        h2 += (le32(&m[6..]) >> 4) & 0x3ffffff;
        h3 += (le32(&m[9..]) >> 6) & 0x3ffffff;
        h4 += (le32(&m[12..]) >> 8) | hibit;

        let d0 = h0 as u64 * r0 as u64
            + h1 as u64 * s4 as u64
            + h2 as u64 * s3 as u64
            + h3 as u64 * s2 as u64
            + h4 as u64 * s1 as u64;
        let mut d1 = h0 as u64 * r1 as u64
            + h1 as u64 * r0 as u64
            + h2 as u64 * s4 as u64
            + h3 as u64 * s3 as u64
            + h4 as u64 * s2 as u64;
        let mut d2 = h0 as u64 * r2 as u64
            + h1 as u64 * r1 as u64
            + h2 as u64 * r0 as u64
            + h3 as u64 * s4 as u64
            + h4 as u64 * s3 as u64;
        let mut d3 = h0 as u64 * r3 as u64
            + h1 as u64 * r2 as u64
            + h2 as u64 * r1 as u64
            + h3 as u64 * r0 as u64
            + h4 as u64 * s4 as u64;
        let mut d4 = h0 as u64 * r4 as u64
            + h1 as u64 * r3 as u64
            + h2 as u64 * r2 as u64
            + h3 as u64 * r1 as u64
            + h4 as u64 * r0 as u64;

        let mut c = (d0 >> 26) as u64;
        h0 = d0 as u32 & 0x3ffffff;
        d1 += c;
        c = d1 >> 26;
        h1 = d1 as u32 & 0x3ffffff;
        d2 += c;
        c = d2 >> 26;
        h2 = d2 as u32 & 0x3ffffff;
        d3 += c;
        c = d3 >> 26;
        h3 = d3 as u32 & 0x3ffffff;
        d4 += c;
        c = d4 >> 26;
        h4 = d4 as u32 & 0x3ffffff;
        h0 += (c as u32).wrapping_mul(5);
        c = (h0 >> 26) as u64;
        h0 &= 0x3ffffff;
        h1 += c as u32;
    }

    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
    h[3] = h3;
    h[4] = h4;
}

pub fn mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let r = [
        le32(&key[0..]) & 0x3ffffff,
        (le32(&key[3..]) >> 2) & 0x3ffff03,
        (le32(&key[6..]) >> 4) & 0x3ffc0ff,
        (le32(&key[9..]) >> 6) & 0x3f03fff,
        (le32(&key[12..]) >> 8) & 0x00fffff,
    ];
    let pad = [
        le32(&key[16..]),
        le32(&key[20..]),
        le32(&key[24..]),
        le32(&key[28..]),
    ];
    let mut h = [0u32; 5];

    let full = msg.len() - msg.len() % 16;
    if full > 0 {
        blocks(&mut h, &msg[..full], 1 << 24, &r);
    }
    let rem = msg.len() - full;
    if rem > 0 {
        let mut buf = [0u8; 16];
        buf[..rem].copy_from_slice(&msg[full..]);
        buf[rem] = 1;
        blocks(&mut h, &buf, 0, &r);
    }

    let mut h0 = h[0];
    let mut h1 = h[1];
    let mut h2 = h[2];
    let mut h3 = h[3];
    let mut h4 = h[4];

    let mut c = h1 >> 26;
    h1 &= 0x3ffffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ffffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ffffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ffffff;
    h0 += c.wrapping_mul(5);
    c = h0 >> 26;
    h0 &= 0x3ffffff;
    h1 += c;

    let mut g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x3ffffff;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x3ffffff;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x3ffffff;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x3ffffff;
    let mut g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mut mask = (g4 >> 31).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    mask = !mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0 | (h1 << 26)) & 0xffffffff;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff;

    let mut f = h0 as u64 + pad[0] as u64;
    h0 = f as u32;
    f = h1 as u64 + pad[1] as u64 + (f >> 32);
    h1 = f as u32;
    f = h2 as u64 + pad[2] as u64 + (f >> 32);
    h2 = f as u32;
    f = h3 as u64 + pad[3] as u64 + (f >> 32);
    h3 = f as u32;

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&h0.to_le_bytes());
    out[4..8].copy_from_slice(&h1.to_le_bytes());
    out[8..12].copy_from_slice(&h2.to_le_bytes());
    out[12..16].copy_from_slice(&h3.to_le_bytes());
    out
}
