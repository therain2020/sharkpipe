//! Helpers shared between the Windows (dynamic `wpcap.dll` loading) and Unix
//! (linked `libpcap`) backends: FFI struct layouts, error classification and
//! the `pcap_pkthdr` timestamp/length decoder.

#![allow(dead_code)]

use crate::LiveError;
use sharkpipe_core::RawFrame;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const PCAP_ERRBUF_SIZE: usize = 256;
pub(crate) const PCAP_IF_LOOPBACK: u32 = 0x0000_0001;
pub(crate) const SNAPLEN: c_int = 65535;
pub(crate) const PCAP_TO_MS: c_int = 200;
pub(crate) const MAX_CAPTURE_LEN: u32 = 16 * 1024 * 1024;
/// `PCAP_NETMASK_UNKNOWN` from pcap/pcap.h — used for `pcap_compile` when the
/// netmask of the capture device is not known.
pub(crate) const PCAP_NETMASK_UNKNOWN: u32 = 0xffff_ffff;

pub(crate) type PcapT = c_void;

/// `struct pcap_if` from pcap/pcap.h: next, name, description, addresses,
/// flags. Same layout on Windows (Npcap) and Unix (libpcap).
#[repr(C)]
pub(crate) struct PcapIf {
    pub next: *mut PcapIf,
    pub name: *mut c_char,
    pub description: *mut c_char,
    pub addresses: *mut c_void,
    pub flags: u32,
}

/// `struct bpf_program` from pcap/bpf.h:
/// `{ u_int bf_len; struct bpf_insn *bf_insns; }`.
/// `#[repr(C)]` inserts 4 bytes of padding after `bf_len` on 64-bit targets,
/// giving the C layout (16 bytes on 64-bit, 8 bytes on 32-bit).
#[repr(C)]
pub(crate) struct BpfProgram {
    pub bf_len: u32,
    pub bf_insns: *mut c_void,
}

pub(crate) fn empty_bpf_program() -> BpfProgram {
    BpfProgram {
        bf_len: 0,
        bf_insns: ptr::null_mut(),
    }
}

pub(crate) fn cstr_buf(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).trim().to_string()
}

pub(crate) unsafe fn cstr_opt(p: *const c_char) -> String {
    if p.is_null() {
        String::new()
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

pub(crate) fn classify_err(msg: &str) -> LiveError {
    let lower = msg.to_ascii_lowercase();
    let permission = lower.contains("permission")
        || lower.contains("access")
        || lower.contains("administrator")
        || lower.contains("elevation")
        || lower.contains("privilege");
    if permission {
        LiveError::Permission(msg.to_string())
    } else {
        LiveError::Device(msg.to_string())
    }
}

// ---------------------------------------------------------------------------
// pcap_pkthdr decoding.
//
// The ABI layout of `struct pcap_pkthdr` differs per platform:
//
// * Windows (Npcap, MSVC headers, LLP64): `long` is 32 bits even on x64, so
//   `struct timeval` is `{ i32 tv_sec, i32 tv_usec }` and the header is
//   16 bytes: { i32, i32, u32 caplen, u32 len }. Npcap also ships a build with
//   a 64-bit timeval: { i64, i32, u32 caplen, u32 len } (20 bytes in theory —
//   we read it at the offsets the old decoder used).
// * Unix (libpcap): `time_t tv_sec; suseconds_t tv_usec;` — 64-bit on LP64
//   Linux/macOS (16-byte timeval → 24-byte header: { i64, i64, u32, u32 })
//   and 32-bit on ILP32 targets ({ i32, i32, u32, u32 }).
//
// Reads use host endianness, which matches the host's libpcap. To be robust
// against ABI surprises, the first packets are sanity-checked against "the
// timestamp is near now and the lengths are consistent" and the decoder
// switches layout if the default one looks bogus.
// ---------------------------------------------------------------------------

const SEC_MIN: i64 = 946_684_800; // 2000-01-01
const SEC_MAX: i64 = 4_102_444_800; // 2100-01-01

type HdrReader = unsafe fn(*const c_void) -> (i64, i64, u32, u32);

unsafe fn read_fixed(
    hdr: *const c_void,
    sec_off: usize,
    sec_i64: bool,
    usec_off: usize,
    usec_i64: bool,
    caplen_off: usize,
    len_off: usize,
) -> (i64, i64, u32, u32) {
    let p = hdr as *const u8;
    let sec = if sec_i64 {
        (p.add(sec_off) as *const i64).read_unaligned()
    } else {
        (p.add(sec_off) as *const i32).read_unaligned() as i64
    };
    let usec = if usec_i64 {
        (p.add(usec_off) as *const i64).read_unaligned()
    } else {
        (p.add(usec_off) as *const i32).read_unaligned() as i64
    };
    let caplen = (p.add(caplen_off) as *const u32).read_unaligned();
    let len = (p.add(len_off) as *const u32).read_unaligned();
    (sec, usec, caplen, len)
}

/// Windows LLP64 `struct timeval` (two 32-bit longs): 16-byte header.
unsafe fn read_win32(hdr: *const c_void) -> (i64, i64, u32, u32) {
    read_fixed(hdr, 0, false, 4, false, 8, 12)
}

/// Windows hypothetical wide-timeval layout: { i64 tv_sec, i32 tv_usec, u32 caplen, u32 len }.
unsafe fn read_win_wide(hdr: *const c_void) -> (i64, i64, u32, u32) {
    read_fixed(hdr, 0, true, 8, false, 12, 16)
}

/// Unix ILP32 layout: { i32 tv_sec, i32 tv_usec, u32 caplen, u32 len }.
unsafe fn read_unix32(hdr: *const c_void) -> (i64, i64, u32, u32) {
    read_fixed(hdr, 0, false, 4, false, 8, 12)
}

/// Unix LP64 layout: { i64 tv_sec, i64 tv_usec, u32 caplen, u32 len } (24 bytes).
unsafe fn read_unix_wide(hdr: *const c_void) -> (i64, i64, u32, u32) {
    read_fixed(hdr, 0, true, 8, true, 16, 20)
}

pub(crate) struct HeaderDecoder {
    /// `Some(true)` = wide-timeval layout, `Some(false)` = narrow layout,
    /// `None` = not yet decided (first packet probes both).
    wide_ts: Option<bool>,
    /// Which layout to try first on the probing packet.
    default_wide: bool,
    now_sec: i64,
    narrow: HdrReader,
    wide: HdrReader,
}

impl HeaderDecoder {
    /// Decoder for Npcap's `struct pcap_pkthdr` (defaults to the LLP64 16-byte layout).
    #[cfg(windows)]
    pub(crate) fn windows() -> Self {
        Self::new(false, read_win32, read_win_wide)
    }

    /// Decoder for libpcap's `struct pcap_pkthdr` (defaults to the LP64 24-byte
    /// layout on 64-bit targets, 16-byte layout otherwise).
    #[cfg(unix)]
    pub(crate) fn unix() -> Self {
        let default_wide = std::mem::size_of::<usize>() == 8;
        Self::new(default_wide, read_unix32, read_unix_wide)
    }

    fn new(default_wide: bool, narrow: HdrReader, wide: HdrReader) -> Self {
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(1_700_000_000);
        HeaderDecoder {
            wide_ts: None,
            default_wide,
            now_sec,
            narrow,
            wide,
        }
    }

    fn plausible(&self, sec: i64, usec: i64, caplen: u32, len: u32) -> bool {
        sec >= SEC_MIN
            && sec <= SEC_MAX
            && (sec - self.now_sec).abs() <= 86_400
            && (0..1_000_000).contains(&usec)
            && caplen <= 262_144
            && len <= MAX_CAPTURE_LEN
            && caplen <= len
    }

    /// Decode `struct pcap_pkthdr` into (ts_sec, ts_usec, caplen, len).
    pub(crate) unsafe fn decode(&mut self, hdr: *const c_void) -> (i64, i64, u32, u32) {
        match self.wide_ts {
            Some(true) => (self.wide)(hdr),
            Some(false) => (self.narrow)(hdr),
            None => {
                let (first_wide, second_wide) = if self.default_wide {
                    (true, false)
                } else {
                    (false, true)
                };
                let first = if first_wide {
                    (self.wide)(hdr)
                } else {
                    (self.narrow)(hdr)
                };
                if self.plausible(first.0, first.1, first.2, first.3) {
                    self.wide_ts = Some(first_wide);
                    return first;
                }
                let second = if second_wide {
                    (self.wide)(hdr)
                } else {
                    (self.narrow)(hdr)
                };
                if self.plausible(second.0, second.1, second.2, second.3) {
                    self.wide_ts = Some(second_wide);
                    second
                } else {
                    self.wide_ts = Some(first_wide);
                    first
                }
            }
        }
    }
}

/// Assemble a `RawFrame` from decoded `pcap_pkthdr` fields, normalizing
/// overlarge microsecond values into the seconds field.
pub(crate) fn build_frame(
    number: u32,
    mut sec: i64,
    usec: i64,
    caplen: u32,
    len: u32,
    link_type: u16,
    data: &[u8],
) -> RawFrame {
    let caplen = caplen.min(MAX_CAPTURE_LEN);
    let mut usec = usec.max(0);
    if usec >= 1_000_000 {
        sec += usec / 1_000_000;
        usec %= 1_000_000;
    }
    RawFrame {
        number,
        ts_sec: sec,
        ts_nsec: (usec as u32) * 1000,
        captured_len: caplen,
        original_len: len.max(caplen),
        link_type,
        interface_id: 0,
        data: data.to_vec(),
    }
}
