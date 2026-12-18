//! QPACK (RFC 9204) field-section decompression for HTTP/3.
//!
//! Implements:
//! - the full 99-entry static table (RFC 9204 Appendix A);
//! - prefixed integer decoding (RFC 7541 §5.1, as reused by QPACK §4.1.1);
//! - string literals with the HPACK Huffman code (RFC 7541 Appendix B);
//! - all four field line representations (static and dynamic references,
//!   relative and post-base indexing);
//! - the decoder-side dynamic table with encoder-stream instructions
//!   (Set Dynamic Table Capacity, Insert With Name Reference, Insert With
//!   Literal Name, Duplicate) and entry eviction.
//!
//! Deviation: blocked field sections are not buffered until the encoder
//! stream catches up across QUIC packets that arrive out of order. A field
//! section whose Required Insert Count exceeds the entries available at
//! decode time is decoded best-effort: static and literal field lines are
//! still recovered, dynamic references that cannot be resolved are skipped
//! and reported to the caller (`FieldSection::unresolved` / `blocked`).

use std::collections::VecDeque;
use std::sync::OnceLock;

/// RFC 9204 Appendix A static table (99 entries, index 0..=98).
pub const STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// Static table lookup by index.
pub fn static_entry(index: u64) -> Option<(&'static str, &'static str)> {
    usize::try_from(index)
        .ok()
        .and_then(|i| STATIC_TABLE.get(i))
        .copied()
}

// ---------------------------------------------------------------------------
// Prefixed integers (RFC 7541 §5.1 / RFC 9204 §4.1.1)
// ---------------------------------------------------------------------------

/// Read a prefixed integer whose first byte has already been consumed and
/// placed in `first`; `*pos` must point just past `first`. Returns `None` if
/// the encoding is truncated or oversized.
fn int_after_first(data: &[u8], pos: &mut usize, first: u8, bits: u8) -> Option<u64> {
    let max = (1u64 << bits) - 1;
    let mut val = (first as u64) & max;
    let mut p = *pos;
    if val >= max {
        let mut m = 0u32;
        loop {
            let b = *data.get(p)?;
            p += 1;
            if m > 56 {
                return None;
            }
            val = val.checked_add(((b & 0x7f) as u64) << m)?;
            if b & 0x80 == 0 {
                break;
            }
            m += 7;
        }
    }
    *pos = p;
    Some(val)
}

/// Read an `bits`-wide prefixed integer at `*pos` (consumes the first byte).
pub fn read_prefix_int(data: &[u8], pos: &mut usize, bits: u8) -> Option<u64> {
    let first = *data.get(*pos)?;
    *pos += 1;
    int_after_first(data, pos, first, bits)
}

// ---------------------------------------------------------------------------
// String literals
// ---------------------------------------------------------------------------

/// Read a string literal whose first byte is shared with earlier fields: the
/// Huffman flag is `h_bit` and the length uses a `bits`-wide prefix in `first`.
/// `*pos` must point just past `first`.
fn string_after_first(
    data: &[u8],
    pos: &mut usize,
    first: u8,
    h_bit: u8,
    bits: u8,
) -> Result<String, String> {
    let huff = h_bit != 0 && (first & h_bit) != 0;
    let len = int_after_first(data, pos, first, bits).ok_or("truncated string length")?;
    let len = usize::try_from(len).map_err(|_| "string length overflow")?;
    let start = *pos;
    let end = start.checked_add(len).ok_or("string length overflow")?;
    let bytes = data.get(start..end).ok_or("truncated string")?;
    *pos = end;
    if huff {
        huffman_decode(bytes)
    } else {
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// Read an 8-bit prefix string literal (H bit + 7-bit length) at `*pos`.
pub fn read_string(data: &[u8], pos: &mut usize) -> Result<String, String> {
    let first = *data.get(*pos).ok_or("truncated string")?;
    *pos += 1;
    string_after_first(data, pos, first, 0x80, 7)
}

/// RFC 7541 Appendix B Huffman code: `(code aligned to LSB, bit length)` for
/// symbols 0..=255 and EOS (256).
const HUFFMAN_CODES: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

struct HuffTrie {
    child: Vec<[i32; 2]>,
    sym: Vec<i16>,
}

fn huff_trie() -> &'static HuffTrie {
    static TRIE: OnceLock<HuffTrie> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut child: Vec<[i32; 2]> = vec![[-1, -1]];
        let mut sym: Vec<i16> = vec![-1];
        for (s, &(code, len)) in HUFFMAN_CODES.iter().enumerate() {
            let mut node = 0usize;
            for i in (0..len).rev() {
                let bit = ((code >> i) & 1) as usize;
                if child[node][bit] == -1 {
                    let next = child.len();
                    child.push([-1, -1]);
                    sym.push(-1);
                    child[node][bit] = next as i32;
                }
                node = child[node][bit] as usize;
            }
            sym[node] = s as i16;
        }
        HuffTrie { child, sym }
    })
}

/// Decode an HPACK Huffman-coded string (RFC 7541 Section 5.2). Trailing
/// padding (up to 7 bits) must correspond to the MSB prefix of EOS.
pub fn huffman_decode(data: &[u8]) -> Result<String, String> {
    let trie = huff_trie();
    let mut out: Vec<u8> = Vec::new();
    let mut node = 0usize;
    let mut pending_bits: u32 = 0;
    let mut pending_len: u32 = 0;
    for &byte in data {
        for i in (0..8).rev() {
            let bit = ((byte >> i) & 1) as usize;
            pending_bits = (pending_bits << 1) | bit as u32;
            pending_len += 1;
            let next = trie.child[node][bit];
            if next < 0 {
                return Err("invalid Huffman code".to_string());
            }
            node = next as usize;
            let s = trie.sym[node];
            if s >= 0 {
                if s == 256 {
                    return Err("EOS symbol in Huffman string".to_string());
                }
                out.push(s as u8);
                node = 0;
                pending_bits = 0;
                pending_len = 0;
            }
        }
    }
    if node != 0 {
        // Trailing padding: at most 7 bits, all ones (EOS MSB prefix).
        if pending_len > 7 || pending_bits != (1u32 << pending_len) - 1 {
            return Err("invalid Huffman padding".to_string());
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}


// ---------------------------------------------------------------------------
// Dynamic table (decoder side)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Entry {
    abs: u64,
    name: String,
    value: String,
    size: u64,
}

/// Decoder-side QPACK dynamic table, fed by encoder-stream instructions.
#[derive(Debug, Clone, Default)]
pub struct DynamicTable {
    entries: VecDeque<Entry>,
    insert_count: u64,
    capacity: u64,
    size: u64,
}

impl DynamicTable {
    /// Current dynamic table capacity in bytes (set by the encoder).
    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    /// Total bytes currently occupied by entries (name + value + 32 each).
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Number of entries currently in the table.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total number of insertions ever performed (InsertCount).
    pub fn insert_count(&self) -> u64 {
        self.insert_count
    }

    /// MaxEntries = floor(MaxTableCapacity / 32).
    pub fn max_entries(&self) -> u64 {
        self.capacity / 32
    }

    /// Set the dynamic table capacity, evicting entries as needed.
    pub fn set_capacity(&mut self, capacity: u64) {
        self.capacity = capacity;
        self.evict_to_fit(0);
    }

    fn evict_to_fit(&mut self, extra: u64) {
        while let Some(front) = self.entries.front() {
            if self.size + extra <= self.capacity {
                break;
            }
            let s = front.size;
            self.entries.pop_front();
            self.size -= s;
        }
    }

    /// Insert an entry with absolute index `insert_count`. Returns Err if the
    /// entry does not fit into the current capacity.
    pub fn insert(&mut self, name: String, value: String) -> Result<(), String> {
        let size = name.len() as u64 + value.len() as u64 + 32;
        if size > self.capacity {
            return Err(format!(
                "QPACK dynamic table entry of {} bytes exceeds capacity {}",
                size, self.capacity
            ));
        }
        self.evict_to_fit(size);
        let abs = self.insert_count;
        self.insert_count += 1;
        self.size += size;
        self.entries.push_back(Entry {
            abs,
            name,
            value,
            size,
        });
        Ok(())
    }

    /// Look up an entry by absolute index.
    pub fn get_abs(&self, abs: u64) -> Option<(&str, &str)> {
        if self.entries.is_empty() {
            return None;
        }
        let first = self.entries.front()?.abs;
        if abs < first || abs >= first + self.entries.len() as u64 {
            return None;
        }
        let idx = (abs - first) as usize;
        self.entries
            .get(idx)
            .map(|e| (e.name.as_str(), e.value.as_str()))
    }

    /// Look up an entry by relative index (0 = most recently inserted). Used
    /// by encoder-stream instructions.
    pub fn get_rel(&self, rel: u64) -> Option<(&str, &str)> {
        let abs = self.insert_count.checked_sub(rel.checked_add(1)?)?;
        self.get_abs(abs)
    }
}

/// Process an unframed sequence of QPACK encoder instructions (encoder stream
/// type 0x02) from `data[*pos..]`. Stops at the first incomplete instruction
/// without consuming it, so the caller can retry when more bytes arrive.
/// Returns the number of instructions applied.
pub fn process_encoder_instructions(
    table: &mut DynamicTable,
    data: &[u8],
    pos: &mut usize,
) -> Result<usize, String> {
    enum Instr {
        SetCap(u64),
        InsertNameRef {
            static_ref: bool,
            idx: u64,
            value: String,
        },
        InsertLit {
            name: String,
            value: String,
        },
        Duplicate(u64),
    }

    let mut p = *pos;
    let mut applied = 0usize;
    while p < data.len() {
        let start = p;
        let first = data[p];
        p += 1;
        let instr = if first & 0x80 != 0 {
            // Insert With Name Reference: 1 T NameIndex(6+), then value string.
            let static_ref = first & 0x40 != 0;
            let Some(idx) = int_after_first(data, &mut p, first, 6) else {
                p = start;
                break;
            };
            let Ok(value) = read_string(data, &mut p) else {
                p = start;
                break;
            };
            Instr::InsertNameRef {
                static_ref,
                idx,
                value,
            }
        } else if first & 0x40 != 0 {
            // Insert With Literal Name: 0 1 H NameLength(5+), value string.
            let Ok(name) = string_after_first(data, &mut p, first, 0x20, 5) else {
                p = start;
                break;
            };
            let Ok(value) = read_string(data, &mut p) else {
                p = start;
                break;
            };
            Instr::InsertLit { name, value }
        } else if first & 0x20 != 0 {
            // Set Dynamic Table Capacity: 0 0 1 Capacity(5+).
            let Some(cap) = int_after_first(data, &mut p, first, 5) else {
                p = start;
                break;
            };
            Instr::SetCap(cap)
        } else {
            // Duplicate: 0 0 0 Index(5+).
            let Some(idx) = int_after_first(data, &mut p, first, 5) else {
                p = start;
                break;
            };
            Instr::Duplicate(idx)
        };

        let result = match instr {
            Instr::SetCap(cap) => {
                table.set_capacity(cap);
                Ok(())
            }
            Instr::InsertNameRef {
                static_ref,
                idx,
                value,
            } => {
                let name = if static_ref {
                    static_entry(idx).map(|(n, _)| n.to_string())
                } else {
                    table.get_rel(idx).map(|(n, _)| n.to_string())
                };
                match name {
                    Some(n) => table.insert(n, value),
                    None => Err(format!(
                        "QPACK encoder instruction references unknown name index {}",
                        idx
                    )),
                }
            }
            Instr::InsertLit { name, value } => table.insert(name, value),
            Instr::Duplicate(idx) => match table.get_rel(idx) {
                Some((n, v)) => {
                    let (n, v) = (n.to_string(), v.to_string());
                    table.insert(n, v)
                }
                None => Err(format!(
                    "QPACK duplicate references unknown relative index {}",
                    idx
                )),
            },
        };
        if let Err(e) = result {
            *pos = p;
            return Err(e);
        }
        applied += 1;
    }
    *pos = p;
    Ok(applied)
}

// ---------------------------------------------------------------------------
// Field section decoding (RFC 9204 §4.5)
// ---------------------------------------------------------------------------

/// Decoded QPACK field section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldSection {
    pub headers: Vec<(String, String)>,
    pub required_insert_count: u64,
    pub base: u64,
    /// True if Required Insert Count exceeds the entries known at decode time.
    pub blocked: bool,
    /// Field lines referencing dynamic table entries that could not be resolved.
    pub unresolved: usize,
    pub error: Option<String>,
}

/// Resolve a dynamic relative index against `base`: absolute = base - rel - 1.
fn dynamic_rel(table: &DynamicTable, base: u64, rel: u64) -> Option<(&str, &str)> {
    let abs = base.checked_sub(rel.checked_add(1)?)?;
    table.get_abs(abs)
}

/// Decode an encoded field section (RFC 9204 §4.5) against the connection's
/// dynamic table. Never panics on malformed input; problems are reported via
/// `FieldSection::error` and `unresolved`.
pub fn decode_field_section(table: &DynamicTable, data: &[u8]) -> FieldSection {
    let mut fs = FieldSection::default();
    let mut pos = 0usize;

    // --- Required Insert Count (8-bit prefix, §4.5.1.1) ---
    let Some(enc) = read_prefix_int(data, &mut pos, 8) else {
        fs.error = Some("truncated Required Insert Count".to_string());
        return fs;
    };
    let total = table.insert_count();
    let max_entries = table.max_entries();
    let mut ric = 0u64;
    if enc != 0 {
        if max_entries == 0 {
            fs.error = Some("non-zero Required Insert Count without dynamic table".to_string());
            fs.blocked = true;
            return fs;
        }
        let full_range = max_entries.saturating_mul(2);
        if enc > full_range {
            fs.error = Some(format!(
                "Required Insert Count {} out of range for MaxEntries {}",
                enc, max_entries
            ));
            return fs;
        }
        let max_value = total.saturating_add(max_entries);
        let max_wrapped = (max_value / full_range) * full_range;
        let Some(mut req) = max_wrapped.checked_add(enc - 1) else {
            fs.error = Some("Required Insert Count overflow".to_string());
            return fs;
        };
        if req > max_value {
            if req <= full_range {
                fs.error = Some("invalid Required Insert Count".to_string());
                return fs;
            }
            req -= full_range;
        }
        if req == 0 {
            fs.error = Some("invalid Required Insert Count".to_string());
            return fs;
        }
        ric = req;
    }
    fs.required_insert_count = ric;
    fs.blocked = ric > total;

    // --- Delta Base (sign bit + 7-bit prefix, §4.5.1.2) ---
    let Some(&db_first) = data.get(pos) else {
        fs.error = Some("truncated Delta Base".to_string());
        return fs;
    };
    let sign = db_first & 0x80 != 0;
    let delta = {
        pos += 1;
        match int_after_first(data, &mut pos, db_first, 7) {
            Some(v) => v,
            None => {
                fs.error = Some("truncated Delta Base".to_string());
                return fs;
            }
        }
    };
    let base = if sign {
        // A sign bit of 1 with RIC <= DeltaBase is invalid (Base would be negative).
        match ric.checked_sub(delta + 1) {
            Some(b) => b,
            None => {
                fs.error = Some("invalid Delta Base (negative Base)".to_string());
                return fs;
            }
        }
    } else {
        match ric.checked_add(delta) {
            Some(b) => b,
            None => {
                fs.error = Some("Delta Base overflow".to_string());
                return fs;
            }
        }
    };
    fs.base = base;

    // --- Field lines (§4.5.2 - §4.5.6) ---
    while pos < data.len() {
        let first = data[pos];
        pos += 1;
        if first & 0x80 != 0 {
            // Indexed Field Line: 1 T Index(6+)
            let static_ref = first & 0x40 != 0;
            let Some(idx) = int_after_first(data, &mut pos, first, 6) else {
                fs.error = Some("truncated indexed field line".to_string());
                break;
            };
            let entry = if static_ref {
                static_entry(idx)
            } else {
                dynamic_rel(table, base, idx)
            };
            match entry {
                Some((n, v)) => fs.headers.push((n.to_string(), v.to_string())),
                None => fs.unresolved += 1,
            }
        } else if first & 0x40 != 0 {
            // Literal Field Line With Name Reference: 0 1 N T NameIndex(4+)
            let static_ref = first & 0x10 != 0;
            let Some(idx) = int_after_first(data, &mut pos, first, 4) else {
                fs.error = Some("truncated literal field line name reference".to_string());
                break;
            };
            let name = if static_ref {
                static_entry(idx).map(|(n, _)| n.to_string())
            } else {
                dynamic_rel(table, base, idx).map(|(n, _)| n.to_string())
            };
            let Ok(value) = read_string(data, &mut pos) else {
                fs.error = Some("truncated literal field line value".to_string());
                break;
            };
            match name {
                Some(n) => fs.headers.push((n, value)),
                None => fs.unresolved += 1,
            }
        } else if first & 0x20 != 0 {
            // Literal Field Line With Literal Name: 0 0 1 N H NameLen(3+)
            let Ok(name) = string_after_first(data, &mut pos, first, 0x08, 3) else {
                fs.error = Some("truncated literal field line name".to_string());
                break;
            };
            let Ok(value) = read_string(data, &mut pos) else {
                fs.error = Some("truncated literal field line value".to_string());
                break;
            };
            fs.headers.push((name, value));
        } else if first & 0x10 != 0 {
            // Indexed Field Line With Post-Base Index: 0 0 0 1 Index(4+)
            let Some(idx) = int_after_first(data, &mut pos, first, 4) else {
                fs.error = Some("truncated post-base indexed field line".to_string());
                break;
            };
            match base.checked_add(idx).and_then(|a| table.get_abs(a)) {
                Some((n, v)) => fs.headers.push((n.to_string(), v.to_string())),
                None => fs.unresolved += 1,
            }
        } else {
            // Literal Field Line With Post-Base Name Reference:
            // 0 0 0 0 N NameIndex(3+)
            let Some(idx) = int_after_first(data, &mut pos, first, 3) else {
                fs.error = Some("truncated post-base name reference".to_string());
                break;
            };
            let name = base
                .checked_add(idx)
                .and_then(|a| table.get_abs(a))
                .map(|(n, _)| n.to_string());
            let Ok(value) = read_string(data, &mut pos) else {
                fs.error = Some("truncated post-base name reference value".to_string());
                break;
            };
            match name {
                Some(n) => fs.headers.push((n, value)),
                None => fs.unresolved += 1,
            }
        }
    }
    fs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_table_has_all_rfc9204_entries() {
        assert_eq!(STATIC_TABLE.len(), 99);
        assert_eq!(static_entry(0), Some((":authority", "")));
        assert_eq!(static_entry(1), Some((":path", "/")));
        assert_eq!(static_entry(17), Some((":method", "GET")));
        assert_eq!(static_entry(25), Some((":status", "200")));
        assert_eq!(static_entry(52), Some(("content-type", "text/html; charset=utf-8")));
        assert_eq!(static_entry(54), Some(("content-type", "text/plain;charset=utf-8")));
        assert_eq!(static_entry(95), Some(("user-agent", "")));
        assert_eq!(
            static_entry(85),
            Some((
                "content-security-policy",
                "script-src 'none'; object-src 'none'; base-uri 'none'"
            ))
        );
        assert_eq!(static_entry(98), Some(("x-frame-options", "sameorigin")));
        assert_eq!(static_entry(99), None);
    }

    #[test]
    fn prefix_int_roundtrip() {
        // RFC 7541 §C.1 style: 10 with 5-bit prefix -> 0x0a.
        let mut pos = 0;
        assert_eq!(read_prefix_int(&[0x0a], &mut pos, 5), Some(10));
        assert_eq!(pos, 1);
        // 1337 with 5-bit prefix -> 0x1f 0x9a 0x0a.
        let mut pos = 0;
        assert_eq!(read_prefix_int(&[0x1f, 0x9a, 0x0a], &mut pos, 5), Some(1337));
        assert_eq!(pos, 3);
        // Truncated continuation.
        let mut pos = 0;
        assert_eq!(read_prefix_int(&[0x1f, 0x9a], &mut pos, 5), None);
    }

    #[test]
    fn huffman_decodes_rfc7541_vector() {
        // RFC 7541 C.4.1: "www.example.com" Huffman-encoded.
        let enc = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(huffman_decode(&enc).unwrap(), "www.example.com");
    }
}
