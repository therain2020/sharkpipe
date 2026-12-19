//! Zero-dependency DEFLATE / zlib / gzip decompression (RFC 1951 / 1950 / 1952).
//!
//! Hand-written inflate (stored, fixed Huffman, dynamic Huffman + LZ77) used
//! by the gRPC dissector for `grpc-encoding: gzip` message bodies. Output is
//! capped at [`MAX_OUTPUT`] to bound decompression bombs; malformed input
//! always returns `Err` and never panics.

/// Hard cap on decompressed output size (16 MiB).
pub const MAX_OUTPUT: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Bit reader (DEFLATE packs bits LSB-first within each byte)
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        debug_assert!(n <= 24);
        while self.bits < n {
            let Some(&b) = self.data.get(self.pos) else {
                return Err("unexpected end of DEFLATE stream".to_string());
            };
            self.pos += 1;
            self.buf |= (b as u32) << self.bits;
            self.bits += 8;
        }
        let v = self.buf & ((1u32 << n) - 1);
        self.buf >>= n;
        self.bits -= n;
        Ok(v)
    }

    /// Discard the remaining bits of the current byte (for stored blocks).
    fn align_byte(&mut self) {
        self.buf = 0;
        self.bits = 0;
    }

    fn read_u16_le(&mut self) -> Result<u16, String> {
        let Some(&a) = self.data.get(self.pos) else {
            return Err("unexpected end of DEFLATE stream".to_string());
        };
        let Some(&b) = self.data.get(self.pos + 1) else {
            return Err("unexpected end of DEFLATE stream".to_string());
        };
        self.pos += 2;
        Ok(a as u16 | ((b as u16) << 8))
    }

    fn copy_bytes(&mut self, len: usize, out: &mut Vec<u8>) -> Result<(), String> {
        let Some(end) = self.pos.checked_add(len) else {
            return Err("DEFLATE length overflow".to_string());
        };
        if end > self.data.len() {
            return Err("unexpected end of DEFLATE stream".to_string());
        }
        if out.len() + len > MAX_OUTPUT {
            return Err("decompressed output exceeds limit".to_string());
        }
        out.extend_from_slice(&self.data[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Canonical Huffman decoding (puff-style count/symbol tables)
// ---------------------------------------------------------------------------

const MAX_BITS: usize = 15;

struct Huffman {
    count: [u16; MAX_BITS + 1],
    symbol: Vec<u16>,
}

impl Huffman {
    fn build(lengths: &[u8]) -> Result<Huffman, String> {
        let mut count = [0u16; MAX_BITS + 1];
        for &l in lengths {
            if l as usize > MAX_BITS {
                return Err("invalid Huffman code length".to_string());
            }
            count[l as usize] += 1;
        }
        count[0] = 0;
        // Reject over-subscribed code sets.
        let mut left: i32 = 1;
        for c in count.iter().take(MAX_BITS + 1).skip(1) {
            left <<= 1;
            left -= *c as i32;
            if left < 0 {
                return Err("oversubscribed Huffman code".to_string());
            }
        }
        let mut offs = [0u16; MAX_BITS + 1];
        for len in 1..MAX_BITS {
            offs[len + 1] = offs[len] + count[len];
        }
        let total: usize = lengths.iter().filter(|&&l| l != 0).count();
        let mut symbol = vec![0u16; total];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let o = offs[l as usize] as usize;
                if o >= symbol.len() {
                    return Err("Huffman table overflow".to_string());
                }
                symbol[o] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Huffman { count, symbol })
    }

    fn decode(&self, br: &mut BitReader) -> Result<u16, String> {
        let mut code: i64 = 0;
        let mut first: i64 = 0;
        let mut index: usize = 0;
        for len in 1..=MAX_BITS {
            code |= br.read_bits(1)? as i64;
            let count = self.count[len] as i64;
            if code >= first && code - first < count {
                let idx = index + (code - first) as usize;
                return self
                    .symbol
                    .get(idx)
                    .copied()
                    .ok_or_else(|| "invalid Huffman code".to_string());
            }
            index += count as usize;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err("invalid Huffman code".to_string())
    }
}

fn fixed_litlen_huffman() -> Huffman {
    let mut lengths = [0u8; 288];
    for (i, l) in lengths.iter_mut().enumerate() {
        *l = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    Huffman::build(&lengths).expect("fixed literal/length tree is valid")
}

fn fixed_dist_huffman() -> Huffman {
    let lengths = [5u8; 32];
    Huffman::build(&lengths).expect("fixed distance tree is valid")
}

// ---------------------------------------------------------------------------
// Length / distance tables (RFC 1951 §3.2.5)
// ---------------------------------------------------------------------------

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Order in which the 3-bit code-length code lengths appear in a dynamic block.
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

// ---------------------------------------------------------------------------
// Block decoding
// ---------------------------------------------------------------------------

fn decode_stored(br: &mut BitReader, out: &mut Vec<u8>) -> Result<(), String> {
    br.align_byte();
    let len = br.read_u16_le()?;
    let nlen = br.read_u16_le()?;
    if len != !nlen {
        return Err("stored block LEN/NLEN mismatch".to_string());
    }
    br.copy_bytes(len as usize, out)
}

fn decode_huffman_block(
    br: &mut BitReader,
    litlen: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    loop {
        let sym = litlen.decode(br)?;
        if sym < 256 {
            if out.len() >= MAX_OUTPUT {
                return Err("decompressed output exceeds limit".to_string());
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else if sym <= 285 {
            let idx = (sym - 257) as usize;
            let len =
                LEN_BASE[idx] as usize + br.read_bits(LEN_EXTRA[idx] as u32)? as usize;
            let dsym = dist.decode(br)?;
            if dsym > 29 {
                return Err(format!("invalid distance symbol {}", dsym));
            }
            let di = dsym as usize;
            let d = DIST_BASE[di] as usize + br.read_bits(DIST_EXTRA[di] as u32)? as usize;
            if d > out.len() {
                return Err("distance exceeds output history".to_string());
            }
            if out.len() + len > MAX_OUTPUT {
                return Err("decompressed output exceeds limit".to_string());
            }
            let start = out.len() - d;
            for k in 0..len {
                let b = out[start + k];
                out.push(b);
            }
        } else {
            return Err(format!("invalid literal/length symbol {}", sym));
        }
    }
}

fn read_dynamic_tables(br: &mut BitReader) -> Result<(Huffman, Huffman), String> {
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err("too many literal/length or distance codes".to_string());
    }
    let mut cl_lens = [0u8; 19];
    for i in 0..hclen {
        cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
    }
    let cl_huff = Huffman::build(&cl_lens)?;
    let total = hlit + hdist;
    let mut lengths = vec![0u8; total];
    let mut i = 0usize;
    while i < total {
        let sym = cl_huff.decode(br)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err("code length repeat with no previous length".to_string());
                }
                let prev = lengths[i - 1];
                let rep = br.read_bits(2)? as usize + 3;
                if i + rep > total {
                    return Err("code length repeat overflows table".to_string());
                }
                for slot in lengths.iter_mut().skip(i).take(rep) {
                    *slot = prev;
                }
                i += rep;
            }
            17 => {
                let rep = br.read_bits(3)? as usize + 3;
                if i + rep > total {
                    return Err("code length repeat overflows table".to_string());
                }
                i += rep;
            }
            18 => {
                let rep = br.read_bits(7)? as usize + 11;
                if i + rep > total {
                    return Err("code length repeat overflows table".to_string());
                }
                i += rep;
            }
            _ => return Err("invalid code length symbol".to_string()),
        }
    }
    let litlen = Huffman::build(&lengths[..hlit])?;
    let dist = Huffman::build(&lengths[hlit..])?;
    Ok((litlen, dist))
}

fn inflate_body(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => decode_stored(&mut br, &mut out)?,
            1 => {
                let litlen = fixed_litlen_huffman();
                let dist = fixed_dist_huffman();
                decode_huffman_block(&mut br, &litlen, &dist, &mut out)?;
            }
            2 => {
                let (litlen, dist) = read_dynamic_tables(&mut br)?;
                decode_huffman_block(&mut br, &litlen, &dist, &mut out)?;
            }
            _ => return Err("invalid DEFLATE block type 3".to_string()),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Checksums
// ---------------------------------------------------------------------------

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = make_crc32_table();

/// IEEE 802.3 CRC-32 (as used by gzip).
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c = CRC32_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Decompress a raw DEFLATE stream (RFC 1951). Trailing bytes after the final
/// block are ignored.
pub fn deflate_decompress(input: &[u8]) -> Result<Vec<u8>, String> {
    inflate_body(input)
}

/// Decompress a zlib-wrapped DEFLATE stream (RFC 1950): validates the 2-byte
/// header (CM==8, FCHECK, no FDICT) and the 4-byte Adler-32 trailer.
pub fn zlib_decompress(input: &[u8]) -> Result<Vec<u8>, String> {
    if input.len() < 6 {
        return Err("zlib stream too short".to_string());
    }
    let cmf = input[0];
    let flg = input[1];
    if cmf & 0x0f != 8 {
        return Err(format!(
            "unsupported zlib compression method {}",
            cmf & 0x0f
        ));
    }
    if cmf >> 4 > 7 {
        return Err("invalid zlib window size".to_string());
    }
    if ((cmf as u16) << 8 | flg as u16) % 31 != 0 {
        return Err("zlib header check failed".to_string());
    }
    if flg & 0x20 != 0 {
        return Err("zlib preset dictionary (FDICT) not supported".to_string());
    }
    let out = inflate_body(&input[2..])?;
    let n = input.len();
    let expected = u32::from_be_bytes([input[n - 4], input[n - 3], input[n - 2], input[n - 1]]);
    if adler32(&out) != expected {
        return Err("zlib Adler-32 mismatch".to_string());
    }
    Ok(out)
}

fn skip_cstr(input: &[u8], mut pos: usize) -> Result<usize, String> {
    loop {
        let Some(&b) = input.get(pos) else {
            return Err("truncated gzip header string".to_string());
        };
        pos += 1;
        if b == 0 {
            return Ok(pos);
        }
    }
}

/// Decompress a gzip container (RFC 1952): validates the magic / CM, skips
/// optional FEXTRA / FNAME / FCOMMENT / FHCRC header fields, inflates the
/// DEFLATE body and verifies the CRC-32 + ISIZE trailer.
pub fn gzip_decompress(input: &[u8]) -> Result<Vec<u8>, String> {
    if input.len() < 18 {
        return Err("gzip stream too short".to_string());
    }
    if input[0] != 0x1f || input[1] != 0x8b {
        return Err("bad gzip magic".to_string());
    }
    if input[2] != 8 {
        return Err(format!(
            "unsupported gzip compression method {}",
            input[2]
        ));
    }
    let flg = input[3];
    if flg & 0xe0 != 0 {
        return Err("reserved gzip header flags set".to_string());
    }
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        // FEXTRA
        if pos + 2 > input.len() {
            return Err("truncated gzip FEXTRA".to_string());
        }
        let xlen = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos = pos
            .checked_add(2 + xlen)
            .ok_or_else(|| "gzip FEXTRA overflow".to_string())?;
        if pos > input.len() {
            return Err("truncated gzip FEXTRA".to_string());
        }
    }
    if flg & 0x08 != 0 {
        // FNAME
        pos = skip_cstr(input, pos)?;
    }
    if flg & 0x10 != 0 {
        // FCOMMENT
        pos = skip_cstr(input, pos)?;
    }
    if flg & 0x02 != 0 {
        // FHCRC
        pos = pos
            .checked_add(2)
            .ok_or_else(|| "gzip header CRC overflow".to_string())?;
        if pos > input.len() {
            return Err("truncated gzip header CRC".to_string());
        }
    }
    if pos + 8 > input.len() {
        return Err("truncated gzip body".to_string());
    }
    let out = inflate_body(&input[pos..])?;
    let n = input.len();
    // Trailer: CRC32 (4 bytes LE) followed by ISIZE (4 bytes LE).
    let expected_crc =
        u32::from_le_bytes([input[n - 8], input[n - 7], input[n - 6], input[n - 5]]);
    let expected_size =
        u32::from_le_bytes([input[n - 4], input[n - 3], input[n - 2], input[n - 1]]);
    if crc32(&out) != expected_crc {
        return Err("gzip CRC32 mismatch".to_string());
    }
    if (out.len() as u32) != expected_size {
        return Err("gzip ISIZE mismatch".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_and_adler32_known_vectors() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(adler32(b"123456789"), 0x091E_01DE);
        assert_eq!(adler32(b""), 1);

        // zlib header check: CM!=8, bad FCHECK, FDICT.
        assert!(zlib_decompress(&[0x79, 0x9c, 0x03, 0x00, 0, 0, 0, 0]).is_err());
        assert!(zlib_decompress(&[0x78, 0x00, 0x03, 0x00, 0, 0, 0, 1]).is_err());
        assert!(zlib_decompress(&[0x78, 0xbb, 0x03, 0x00, 0, 0, 0, 1]).is_err());
        assert!(zlib_decompress(&[]).is_err());
        assert!(deflate_decompress(&[]).is_err());
        assert!(gzip_decompress(&[]).is_err());
    }

    #[test]
    fn gzip_and_zlib_reject_corrupt_trailers_and_truncation() {
        // zlib of empty input: 78 9c 03 00 00 00 00 01
        let z = [0x78u8, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(zlib_decompress(&z).unwrap(), b"");
        let mut bad_adler = z;
        bad_adler[7] ^= 1;
        assert!(zlib_decompress(&bad_adler).is_err());
        for cut in 0..z.len() {
            assert!(zlib_decompress(&z[..cut]).is_err(), "cut {}", cut);
        }
        // truncated stored block
        assert!(deflate_decompress(&[0x01, 0x05, 0x00, 0xfa, 0xff, b'a']).is_err());
        // bad stored NLEN
        assert!(deflate_decompress(&[0x01, 0x01, 0x00, 0xff, 0xff, b'a']).is_err());
        // invalid block type 3
        assert!(deflate_decompress(&[0x07]).is_err());
    }

    #[test]
    fn random_inputs_never_panic() {
        for len in 0..40usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let _ = deflate_decompress(&data);
            let _ = zlib_decompress(&data);
            let _ = gzip_decompress(&data);
        }
        for b in 0..=255u8 {
            let _ = deflate_decompress(&[b, 0x00, 0x00, 0x00]);
            let _ = gzip_decompress(&[0x1f, 0x8b, 8, b, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
    }
}
