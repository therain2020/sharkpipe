//! Zero-dependency DEFLATE / zlib / gzip decompression tests (M40).
//! The byte vectors were generated offline with Node's zlib
//! (deflateRawSync / deflateSync / gzipSync) and inlined here so tests stay
//! deterministic and dependency-free.

use sharkpipe_core::inflate::{crc32, deflate_decompress, gzip_decompress, zlib_decompress};

fn hex(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(clean.len() % 2 == 0, "odd hex length");
    clean
        .chunks(2)
        .map(|c| {
            let hi = (c[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (c[1] as char).to_digit(16).expect("hex") as u8;
            (hi << 4) | lo
        })
        .collect()
}

/// Mirror of the generator used for the long dynamic-Huffman vectors.
fn expected_long_plain() -> Vec<u8> {
    let words = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta"];
    let mut out = Vec::new();
    for i in 0..1500usize {
        out.extend_from_slice(words[(i * 7 + i / 11) % words.len()].as_bytes());
        if i % 7 == 0 {
            out.push(b'A' + (i % 26) as u8);
        }
        if i % 11 == 0 {
            out.push(b' ');
        }
    }
    out
}

// "hello world" request with level 0 -> single stored block.
const STORED_HELLO: &str = "010b00f4ff68656c6c6f20776f726c64";
// "hello world" with level 1 -> fixed Huffman block.
const FIXED_HELLO: &str = "cb48cdc9c95728cf2fca490100";
// "hello world" zlib container (RFC 1950).
const ZLIB_HELLO: &str = "789ccb48cdc9c95728cf2fca4901001a0b045d";
// "hello world" gzip container (RFC 1952).
const GZIP_HELLO: &str = "1f8b080000000000000acb48cdc9c95728cf2fca49010085114a0d0b000000";
// Long mixed text compressed with level 9 -> dynamic Huffman block (BTYPE=10).
const DYN_LONG: &str = "8dd6496edb401484e1abe82a9ce779e68e41083b809c180857397da08e6c48b1d47f6dc84da15d2d3ebccfdbf9fd75734ec7eb7e6cfbb1fdb9bcde7fff38fffaf97d3f1fdbcbf6f6b67ddb8f2dde2ec18fd87e6ca7ffa3d567f62e7a131bafefd3fdd17771ef6103f3387d8653acdb989c793cbddbfcb8c1c7dd828707df45f39b232d77ebac75cd633dd97e38138eee0ffd7ab7920b0f8f3edc7dd47df0f7bfde2dc1baf5a30f771b9e9e77b8b99b6ffbca2697d986d2445b5bd9eb6bb10de5251ed2509a7081757bfb509ab0f37428afd118ca563c94263e5a87d2dccdb37e65934b2d43790d3796c2fbb1cd3094261ad0505ee239d7ed2c43790daff6a1dc8f2d120a97b6a1bc440718ca7f777371b126f6a1dc8fadb6d7358f8915f051810ccbb682028ba24088750b4181deae80c34b35d614a858819115f04881940b37acc02c291060dd9c14e82405565cab112a500a0a0ca4802b299060dd5a506022057c289b890ab4acc0c26b3564050abb02bda280a3281073dd8a151851014f289c92028da4c08c8b3540057241818e1558518108cb96820283a2808b75134181daaec0c44bd5d714c858819615584881900b17ac402f29e060dd9814a82405465cab1e2a900a0a34a4c02c291060dd5c50a0230556281b890a94acc0c06bd5650512bb02b5a2c0a428e073dd8c1568518145281c920285a4408f8bd541056241818a151851010fcba682028da2c08c75034181dcae40c74b75d5148858819215184801970b27ac402d2930615d9f14c824055a5cab0b2a100a0a14a4402f29e060dd5850a022054628eb890aa4ac40c36b75660502bb02b9a240a728b072dd88152851814128ec920289a4408d8b7542057c41818c1568518105cb86820285a2408f751d4181d8ae40c54b75d414f058819415684881990b07ac402e29d061dd95148824054a5cab032ae00a0a24a4402d2930615d5f502023055a28bb880a84ac40c16bb567051cbb02b1a240a52830725d8f15485101f3dfea5f";
const ZLIB_LONG: &str = "78da8dd6496edb401484e1abe82a9ce779e68e41083b809c180857397da08e6c48b1d47f6dc84da15d2d3ebccfdbf9fd75734ec7eb7e6cfbb1fdb9bcde7fff38fffaf97d3f1fdbcbf6f6b67ddb8f2dde2ec18fd87e6ca7ffa3d567f62e7a131bafefd3fdd17771ef6103f3387d8653acdb989c793cbddbfcb8c1c7dd828707df45f39b232d77ebac75cd633dd97e38138eee0ffd7ab7920b0f8f3edc7dd47df0f7bfde2dc1baf5a30f771b9e9e77b8b99b6ffbca2697d986d2445b5bd9eb6bb10de5251ed2509a7081757bfb509ab0f37428afd118ca563c94263e5a87d2dccdb37e65934b2d43790d3796c2fbb1cd3094261ad0505ee239d7ed2c43790daff6a1dc8f2d120a97b6a1bc440718ca7f777371b126f6a1dc8fadb6d7358f8915f051810ccbb682028ba24088750b4181deae80c34b35d614a858819115f04881940b37acc02c291060dd9c14e82405565cab112a500a0a0ca4802b299060dd5a506022057c289b890ab4acc0c26b3564050abb02bda280a3281073dd8a151851014f289c92028da4c08c8b3540057241818e1558518108cb96820283a2808b75134181daaec0c44bd5d714c858819615584881900b17ac402f29e060dd9814a82405465cab1e2a900a0a34a4c02c291060dd5c50a0230556281b890a94acc0c06bd5650512bb02b5a2c0a428e073dd8c1568518145281c920285a4408f8bd541056241818a151851010fcba682028da2c08c75034181dcae40c74b75d5148858819215184801970b27ac402d2930615d9f14c824055a5cab0b2a100a0a14a4402f29e060dd5850a022054628eb890aa4ac40c36b75660502bb02b9a240a728b072dd88152851814128ec920289a4408d8b7542057c41818c1568518105cb86820285a2408f751d4181d8ae40c54b75d414f058819415684881990b07ac402e29d061dd95148824054a5cab032ae00a0a24a4402d2930615d5f502023055a28bb880a84ac40c16bb567051cbb02b1a240a52830725d8f15485101f3dfea5ffe13dad0";
const GZIP_LONG: &str = "1f8b080000000000020a8dd6496edb401484e1abe82a9ce779e68e41083b809c180857397da08e6c48b1d47f6dc84da15d2d3ebccfdbf9fd75734ec7eb7e6cfbb1fdb9bcde7fff38fffaf97d3f1fdbcbf6f6b67ddb8f2dde2ec18fd87e6ca7ffa3d567f62e7a131bafefd3fdd17771ef6103f3387d8653acdb989c793cbddbfcb8c1c7dd828707df45f39b232d77ebac75cd633dd97e38138eee0ffd7ab7920b0f8f3edc7dd47df0f7bfde2dc1baf5a30f771b9e9e77b8b99b6ffbca2697d986d2445b5bd9eb6bb10de5251ed2509a7081757bfb509ab0f37428afd118ca563c94263e5a87d2dccdb37e65934b2d43790d3796c2fbb1cd3094261ad0505ee239d7ed2c43790daff6a1dc8f2d120a97b6a1bc440718ca7f777371b126f6a1dc8fadb6d7358f8915f051810ccbb682028ba24088750b4181deae80c34b35d614a858819115f04881940b37acc02c291060dd9c14e82405565cab112a500a0a0ca4802b299060dd5a506022057c289b890ab4acc0c26b3564050abb02bda280a3281073dd8a151851014f289c92028da4c08c8b3540057241818e1558518108cb96820283a2808b75134181daaec0c44bd5d714c858819615584881900b17ac402f29e060dd9814a82405465cab1e2a900a0a34a4c02c291060dd5c50a0230556281b890a94acc0c06bd5650512bb02b5a2c0a428e073dd8c1568518145281c920285a4408f8bd541056241818a151851010fcba682028da2c08c75034181dcae40c74b75d5148858819215184801970b27ac402d2930615d9f14c824055a5cab0b2a100a0a14a4402f29e060dd5850a022054628eb890aa4ac40c36b75660502bb02b9a240a728b072dd88152851814128ec920289a4408d8b7542057c41818c1568518105cb86820285a2408f751d4181d8ae40c54b75d414f058819415684881990b07ac402e29d061dd95148824054a5cab032ae00a0a24a4402d2930615d5f502023055a28bb880a84ac40c16bb567051cbb02b1a240a52830725d8f15485101f3dfea5f73d91c5d551d0000";

#[test]
fn inflate_stored_fixed_dynamic_vectors() {
    assert_eq!(deflate_decompress(&hex(STORED_HELLO)).unwrap(), b"hello world");
    assert_eq!(deflate_decompress(&hex(FIXED_HELLO)).unwrap(), b"hello world");
    // Sanity: the dynamic vector really starts with BTYPE=10.
    let dynv = hex(DYN_LONG);
    assert_eq!((dynv[0] >> 1) & 3, 2, "vector must use dynamic Huffman");
    let expected = expected_long_plain();
    assert_eq!(expected.len(), 7509);
    assert_eq!(deflate_decompress(&dynv).unwrap(), expected);
}

#[test]
fn inflate_zlib_and_gzip_containers() {
    assert_eq!(zlib_decompress(&hex(ZLIB_HELLO)).unwrap(), b"hello world");
    assert_eq!(gzip_decompress(&hex(GZIP_HELLO)).unwrap(), b"hello world");
    let expected = expected_long_plain();
    assert_eq!(zlib_decompress(&hex(ZLIB_LONG)).unwrap(), expected);
    assert_eq!(gzip_decompress(&hex(GZIP_LONG)).unwrap(), expected);
    // Trailing bytes after the final block are ignored by raw deflate.
    let mut padded = hex(FIXED_HELLO);
    padded.extend_from_slice(b"junk");
    assert_eq!(deflate_decompress(&padded).unwrap(), b"hello world");
}

// ---------------------------------------------------------------------------
// Hand-built DEFLATE streams (bit writer mirrors RFC 1951 packing)
// ---------------------------------------------------------------------------

struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    bit: u32,
}

impl BitWriter {
    fn new() -> Self {
        BitWriter {
            out: Vec::new(),
            acc: 0,
            bit: 0,
        }
    }

    fn put_bit(&mut self, b: u32) {
        self.acc |= (b & 1) << self.bit;
        self.bit += 1;
        if self.bit == 8 {
            self.out.push(self.acc as u8);
            self.acc = 0;
            self.bit = 0;
        }
    }

    /// Data elements are packed LSB-first.
    fn put_bits(&mut self, v: u32, n: u32) {
        for i in 0..n {
            self.put_bit((v >> i) & 1);
        }
    }

    /// Huffman codes are packed MSB-first.
    fn put_code(&mut self, code: u32, n: u32) {
        for i in (0..n).rev() {
            self.put_bit((code >> i) & 1);
        }
    }

    fn align(&mut self) {
        if self.bit != 0 {
            self.out.push(self.acc as u8);
            self.acc = 0;
            self.bit = 0;
        }
    }

    fn put_bytes(&mut self, b: &[u8]) {
        self.align();
        self.out.extend_from_slice(b);
    }

    fn finish(mut self) -> Vec<u8> {
        self.align();
        self.out
    }
}

/// Canonical code (code value, bit length) in the RFC 1951 fixed Huffman table.
fn fixed_code(sym: u32) -> (u32, u32) {
    match sym {
        0..=143 => (0x30 + sym, 8),
        144..=255 => (0x190 + sym - 144, 9),
        256..=279 => (sym - 256, 7),
        280..=287 => (0xc0 + sym - 280, 8),
        _ => panic!("symbol out of range"),
    }
}

#[test]
fn inflate_multi_block_stored_and_huffman() {
    // Two stored blocks: non-final "hello" + final " world".
    let mut w = BitWriter::new();
    w.put_bits(0, 1); // BFINAL = 0
    w.put_bits(0, 2); // BTYPE = 00 stored
    w.align();
    w.put_bytes(&[5, 0, 0xfa, 0xff]);
    w.put_bytes(b"hello");
    w.put_bits(1, 1); // BFINAL = 1
    w.put_bits(0, 2); // stored
    w.align();
    w.put_bytes(&[6, 0, 0xf9, 0xff]);
    w.put_bytes(b" world");
    assert_eq!(deflate_decompress(&w.finish()).unwrap(), b"hello world");

    // Fixed-Huffman block, then stored block, then fixed block -> multi-block mix.
    let mut w = BitWriter::new();
    w.put_bits(0, 1);
    w.put_bits(1, 2); // fixed Huffman
    for &b in b"hi" {
        let (c, n) = fixed_code(b as u32);
        w.put_code(c, n);
    }
    let (c, n) = fixed_code(256);
    w.put_code(c, n); // EOB
    // No align here: the next block's BFINAL/BTYPE bits follow immediately;
    // only a stored block aligns (after its 3 header bits) before LEN/NLEN.
    w.put_bits(0, 1);
    w.put_bits(0, 2); // stored non-final
    w.align();
    w.put_bytes(&[1, 0, 0xfe, 0xff]);
    w.put_bytes(b"!");
    w.put_bits(1, 1);
    w.put_bits(1, 2); // fixed final
    let (c, n) = fixed_code(b'z' as u32);
    w.put_code(c, n);
    let (c, n) = fixed_code(256);
    w.put_code(c, n);
    let bytes = w.finish();
    assert_eq!(deflate_decompress(&bytes).unwrap(), b"hi!z");
}

#[test]
fn inflate_lz77_length_distance_copy() {
    // Fixed block: literal 'a', then length 4 (sym 258) at distance 1 (sym 0)
    // -> overlapping copy "aaaa" -> "aaaaa".
    let mut w = BitWriter::new();
    w.put_bits(1, 1);
    w.put_bits(1, 2);
    let (c, n) = fixed_code(b'a' as u32);
    w.put_code(c, n);
    let (c, n) = fixed_code(258); // length 4, 0 extra bits
    w.put_code(c, n);
    w.put_code(0, 5); // distance symbol 0 -> distance 1
    let (c, n) = fixed_code(256);
    w.put_code(c, n);
    assert_eq!(deflate_decompress(&w.finish()).unwrap(), b"aaaaa");

    // Fixed block: length 3 at distance 2 with only 1 byte of history -> error.
    let mut w = BitWriter::new();
    w.put_bits(1, 1);
    w.put_bits(1, 2);
    let (c, n) = fixed_code(b'a' as u32);
    w.put_code(c, n);
    let (c, n) = fixed_code(257); // length 3
    w.put_code(c, n);
    w.put_code(1, 5); // distance symbol 1 -> distance 2 > history
    let err = deflate_decompress(&w.finish()).unwrap_err();
    assert!(err.contains("distance"), "err = {}", err);
}

#[test]
fn inflate_rejects_oversize_output() {
    // Fixed block: literal 'a' followed by repeated (length 258, distance 1).
    // 66_000 repeats expand to > 16 MiB, which must trip the output cap.
    let mut w = BitWriter::new();
    w.put_bits(1, 1);
    w.put_bits(1, 2);
    let (c, n) = fixed_code(b'a' as u32);
    w.put_code(c, n);
    let (c285, n285) = fixed_code(285);
    for _ in 0..66_000 {
        w.put_code(c285, n285);
        w.put_code(0, 5);
    }
    let err = deflate_decompress(&w.finish()).unwrap_err();
    assert!(err.contains("limit"), "err = {}", err);
}

#[test]
fn inflate_malformed_inputs_error_without_panic() {
    // Invalid block type 3.
    assert!(deflate_decompress(&[0x07]).is_err());
    // Truncated stored block.
    assert!(deflate_decompress(&[0x01, 0x05, 0x00, 0xfa, 0xff, b'a']).is_err());
    // Stored block with wrong NLEN.
    assert!(deflate_decompress(&[0x01, 0x01, 0x00, 0xff, 0xff, b'a']).is_err());

    // Every truncated prefix of the known-good vectors must error.
    for s in [STORED_HELLO, FIXED_HELLO] {
        let full = hex(s);
        for cut in 0..full.len() {
            assert!(
                deflate_decompress(&full[..cut]).is_err(),
                "prefix of {} bytes unexpectedly decoded",
                cut
            );
        }
    }
    let zfull = hex(ZLIB_HELLO);
    for cut in 0..zfull.len() {
        assert!(zlib_decompress(&zfull[..cut]).is_err(), "zlib cut {}", cut);
    }
    let gfull = hex(GZIP_HELLO);
    for cut in 0..gfull.len() {
        assert!(gzip_decompress(&gfull[..cut]).is_err(), "gzip cut {}", cut);
    }

    // Corrupt trailers.
    let mut bad_adler = zfull.clone();
    let n = bad_adler.len();
    bad_adler[n - 1] ^= 0x01;
    assert!(zlib_decompress(&bad_adler).is_err());
    let mut bad_crc = gfull.clone();
    bad_crc[n - 5] ^= 0x01;
    assert!(gzip_decompress(&bad_crc).is_err());
    let mut bad_isize = gfull.clone();
    bad_isize[n - 1] ^= 0x01;
    assert!(gzip_decompress(&bad_isize).is_err());
    let mut bad_body = gfull.clone();
    bad_body[12] ^= 0xff;
    assert!(gzip_decompress(&bad_body).is_err());

    // Header validation.
    assert!(zlib_decompress(&[0x79, 0x9c, 0x03, 0x00, 0, 0, 0, 1]).is_err()); // CM != 8
    assert!(zlib_decompress(&[0x78, 0x00, 0x03, 0x00, 0, 0, 0, 1]).is_err()); // FCHECK
    assert!(zlib_decompress(&[0x78, 0xbb, 0x03, 0x00, 0, 0, 0, 1]).is_err()); // FDICT
    assert!(zlib_decompress(&[]).is_err());
    assert!(deflate_decompress(&[]).is_err());
    assert!(gzip_decompress(&[]).is_err());
    let mut bad_magic = gfull.clone();
    bad_magic[0] = 0x1e;
    assert!(gzip_decompress(&bad_magic).is_err());
    let mut bad_cm = gfull.clone();
    bad_cm[2] = 9;
    assert!(gzip_decompress(&bad_cm).is_err());
    let mut bad_flags = gfull.clone();
    bad_flags[3] = 0x20; // reserved flag bit
    assert!(gzip_decompress(&bad_flags).is_err());

    // Optional gzip header fields (FEXTRA + FNAME + FCOMMENT + FHCRC) are skipped.
    let mut with_fields = Vec::new();
    with_fields.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x04 | 0x08 | 0x10 | 0x02]);
    with_fields.extend_from_slice(&[0, 0, 0, 0, 0, 3]); // mtime, xfl, os
    with_fields.extend_from_slice(&[4, 0, 1, 2, 3, 4]); // FEXTRA: xlen=4 + data
    with_fields.extend_from_slice(b"name.txt\0"); // FNAME
    with_fields.extend_from_slice(b"a comment\0"); // FCOMMENT
    with_fields.extend_from_slice(&[0xbe, 0xef]); // FHCRC (value not verified)
    with_fields.extend_from_slice(&gfull[10..]);
    assert_eq!(gzip_decompress(&with_fields).unwrap(), b"hello world");

    // Truncated optional header field -> error, no panic.
    let mut trunc_extra = with_fields.clone();
    trunc_extra.truncate(12);
    assert!(gzip_decompress(&trunc_extra).is_err());

    // Deterministic pseudo-random noise must never panic.
    for len in 0..64usize {
        let noise: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        let _ = deflate_decompress(&noise);
        let _ = zlib_decompress(&noise);
        let _ = gzip_decompress(&noise);
    }
    for b in 0..=255u8 {
        let _ = deflate_decompress(&[b, 0x00, 0x00, 0x00]);
        let _ = gzip_decompress(&[0x1f, 0x8b, 8, b, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
}

#[test]
fn crc32_known_vector() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
}
