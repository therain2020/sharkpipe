//! Live capture via wpcap.dll (Npcap) FFI. Pure std on Windows; no crate
//! dependencies beyond sharkpipe-core.

use std::fmt;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveDevice {
    pub name: String,
    pub description: String,
    pub loopback: bool,
}

#[derive(Debug, Clone)]
pub enum LiveError {
    Unavailable(String),
    Permission(String),
    Device(String),
    Io(String),
}

impl fmt::Display for LiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LiveError::Unavailable(s) => write!(f, "live capture unavailable: {s}"),
            LiveError::Permission(s) => write!(f, "permission denied: {s}"),
            LiveError::Device(s) => write!(f, "device error: {s}"),
            LiveError::Io(s) => write!(f, "io error: {s}"),
        }
    }
}

impl std::error::Error for LiveError {}

#[derive(Debug, Clone, Copy, Default)]
pub struct LiveStats {
    pub packets: u64,
    pub bytes: u64,
}

/// Enumerate capture devices visible through wpcap.dll.
pub fn devices() -> Result<Vec<LiveDevice>, LiveError> {
    imp::devices()
}

/// Capture packets from `device`, feeding each raw frame to `sink`.
///
/// `filter` is part of the interface but capture filters are not compiled in
/// v0.2; passing a non-empty filter returns an error instead of silently
/// capturing unfiltered traffic. If neither `count` nor `seconds` is set the
/// capture stops after 100 packets.
pub fn capture_to_raw(
    device: &str,
    count: Option<u32>,
    seconds: Option<u64>,
    filter: Option<&str>,
    sink: &mut dyn FnMut(sharkpipe_core::RawFrame),
) -> Result<LiveStats, LiveError> {
    imp::capture_to_raw(device, count, seconds, filter, sink)
}

/// Capture packets from `device` and write them to `out_path` as pcapng.
pub fn capture_to_file(
    device: &str,
    out_path: &Path,
    count: Option<u32>,
    seconds: Option<u64>,
) -> Result<LiveStats, LiveError> {
    imp::capture_to_file(device, out_path, count, seconds)
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    fn unavailable() -> LiveError {
        LiveError::Unavailable("live capture is only supported on Windows (Npcap)".to_string())
    }

    pub(super) fn devices() -> Result<Vec<LiveDevice>, LiveError> {
        Err(unavailable())
    }

    pub(super) fn capture_to_raw(
        _device: &str,
        _count: Option<u32>,
        _seconds: Option<u64>,
        _filter: Option<&str>,
        _sink: &mut dyn FnMut(sharkpipe_core::RawFrame),
    ) -> Result<LiveStats, LiveError> {
        Err(unavailable())
    }

    pub(super) fn capture_to_file(
        _device: &str,
        _out_path: &Path,
        _count: Option<u32>,
        _seconds: Option<u64>,
    ) -> Result<LiveStats, LiveError> {
        Err(unavailable())
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use sharkpipe_core::RawFrame;
    use std::ffi::{c_char, c_int, c_void, CStr, CString};
    use std::ptr;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const PCAP_ERRBUF_SIZE: usize = 256;
    const PCAP_IF_LOOPBACK: u32 = 0x0000_0001;
    const SNAPLEN: c_int = 65535;
    const PCAP_TO_MS: c_int = 200;
    const MAX_CAPTURE_LEN: u32 = 16 * 1024 * 1024;

    extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(h: *mut c_void, name: *const c_char) -> *mut c_void;
        fn FreeLibrary(h: *mut c_void) -> i32;
    }

    type PcapT = c_void;

    /// `struct pcap_if` from Npcap's pcap/pcap.h: next, name, description,
    /// addresses, flags.
    #[repr(C)]
    struct PcapIf {
        next: *mut PcapIf,
        name: *mut c_char,
        description: *mut c_char,
        addresses: *mut c_void,
        flags: u32,
    }

    type FnFindAllDevs = unsafe extern "system" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
    type FnFreeAllDevs = unsafe extern "system" fn(*mut PcapIf);
    type FnOpenLive =
        unsafe extern "system" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut PcapT;
    type FnNextEx =
        unsafe extern "system" fn(*mut PcapT, *mut *mut c_void, *mut *const u8) -> c_int;
    type FnClose = unsafe extern "system" fn(*mut PcapT);
    type FnGetErr = unsafe extern "system" fn(*mut PcapT) -> *const c_char;
    type FnDataLink = unsafe extern "system" fn(*mut PcapT) -> c_int;

    struct Wpcap {
        h: *mut c_void,
        findalldevs: FnFindAllDevs,
        freealldevs: FnFreeAllDevs,
        open_live: FnOpenLive,
        next_ex: FnNextEx,
        close: FnClose,
        geterr: FnGetErr,
        datalink: FnDataLink,
    }

    impl Drop for Wpcap {
        fn drop(&mut self) {
            unsafe {
                FreeLibrary(self.h);
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn load_library() -> Option<*mut c_void> {
        let primary = wide(r"C:\Windows\System32\Npcap\wpcap.dll");
        let h = LoadLibraryW(primary.as_ptr());
        if !h.is_null() {
            return Some(h);
        }
        let fallback = wide("wpcap.dll");
        let h = LoadLibraryW(fallback.as_ptr());
        if h.is_null() {
            None
        } else {
            Some(h)
        }
    }

    unsafe fn sym<T: Copy>(h: *mut c_void, name: &[u8]) -> Option<T> {
        let p = GetProcAddress(h, name.as_ptr() as *const c_char);
        if p.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy(&p))
        }
    }

    unsafe fn bind(h: *mut c_void) -> Option<Wpcap> {
        Some(Wpcap {
            h,
            findalldevs: sym(h, b"pcap_findalldevs\0")?,
            freealldevs: sym(h, b"pcap_freealldevs\0")?,
            open_live: sym(h, b"pcap_open_live\0")?,
            next_ex: sym(h, b"pcap_next_ex\0")?,
            close: sym(h, b"pcap_close\0")?,
            geterr: sym(h, b"pcap_geterr\0")?,
            datalink: sym(h, b"pcap_datalink\0")?,
        })
    }

    impl Wpcap {
        fn load() -> Result<Wpcap, LiveError> {
            unsafe {
                let Some(h) = load_library() else {
                    return Err(LiveError::Unavailable(
                        "wpcap.dll not found (Npcap not installed?)".to_string(),
                    ));
                };
                match bind(h) {
                    Some(lib) => Ok(lib),
                    None => {
                        FreeLibrary(h);
                        Err(LiveError::Unavailable(
                            "wpcap.dll is missing required pcap symbols".to_string(),
                        ))
                    }
                }
            }
        }
    }

    fn cstr_buf(buf: &[u8]) -> String {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).trim().to_string()
    }

    unsafe fn cstr_opt(p: *const c_char) -> String {
        if p.is_null() {
            String::new()
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }

    fn classify_err(msg: &str) -> LiveError {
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

    struct DevList<'a> {
        lib: &'a Wpcap,
        head: *mut PcapIf,
    }

    impl Drop for DevList<'_> {
        fn drop(&mut self) {
            unsafe {
                if !self.head.is_null() {
                    (self.lib.freealldevs)(self.head);
                }
            }
        }
    }

    pub(super) fn devices() -> Result<Vec<LiveDevice>, LiveError> {
        let lib = Wpcap::load()?;
        let mut errbuf = [0u8; PCAP_ERRBUF_SIZE];
        let mut alldevs: *mut PcapIf = ptr::null_mut();
        let rc = unsafe { (lib.findalldevs)(&mut alldevs, errbuf.as_mut_ptr() as *mut c_char) };
        if rc != 0 {
            let msg = cstr_buf(&errbuf);
            let msg = if msg.is_empty() {
                "pcap_findalldevs failed".to_string()
            } else {
                msg
            };
            return Err(classify_err(&msg));
        }
        let list = DevList {
            lib: &lib,
            head: alldevs,
        };
        let mut out = Vec::new();
        let mut cur = list.head;
        unsafe {
            while !cur.is_null() {
                let iface = &*cur;
                out.push(LiveDevice {
                    name: cstr_opt(iface.name),
                    description: cstr_opt(iface.description),
                    loopback: iface.flags & PCAP_IF_LOOPBACK != 0,
                });
                cur = iface.next;
            }
        }
        Ok(out)
    }

    struct HandleGuard<'a> {
        lib: &'a Wpcap,
        handle: *mut PcapT,
    }

    impl Drop for HandleGuard<'_> {
        fn drop(&mut self) {
            unsafe {
                (self.lib.close)(self.handle);
            }
        }
    }

    // Npcap's pcap_pkthdr embeds the `struct timeval` from `<winsock2.h>`
    // (pcap/pcap.h includes winsock2.h on _WIN32): `long tv_sec; long tv_usec;`.
    // Windows is LLP64, so `long` is 32 bits even on x64 and the ABI header is
    // 16 bytes: { i32 tv_sec, i32 tv_usec, u32 caplen, u32 len }.
    // To be robust if a future wpcap uses a 64-bit tv_sec layout
    // { i64 tv_sec, i32 tv_usec, u32 caplen, u32 len }, we sanity-check the
    // decoded timestamp/lengths on the first packets and switch if bogus.
    const SEC_MIN: i64 = 946_684_800; // 2000-01-01
    const SEC_MAX: i64 = 4_102_444_800; // 2100-01-01

    struct HeaderDecoder {
        wide_ts: Option<bool>,
        now_sec: i64,
    }

    impl HeaderDecoder {
        fn new() -> Self {
            let now_sec = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(1_700_000_000);
            HeaderDecoder {
                wide_ts: None,
                now_sec,
            }
        }

        fn plausible(&self, sec: i64, usec: i32, caplen: u32, len: u32) -> bool {
            sec >= SEC_MIN
                && sec <= SEC_MAX
                && (sec - self.now_sec).abs() <= 86_400
                && (0..1_000_000).contains(&usec)
                && caplen <= 262_144
                && len <= MAX_CAPTURE_LEN
                && caplen <= len
        }

        /// Decode `struct pcap_pkthdr` into (ts_sec, ts_usec, caplen, len).
        unsafe fn decode(&mut self, hdr: *const c_void) -> (i64, i32, u32, u32) {
            let p = hdr as *const u8;
            let r_i32 = |off: usize| (p.add(off) as *const i32).read_unaligned();
            let r_u32 = |off: usize| (p.add(off) as *const u32).read_unaligned();
            let r_i64 = |off: usize| (p.add(off) as *const i64).read_unaligned();
            let read32 = || (r_i32(0) as i64, r_i32(4), r_u32(8), r_u32(12));
            let read64 = || (r_i64(0), r_i32(8), r_u32(12), r_u32(16));
            match self.wide_ts {
                Some(true) => read64(),
                Some(false) => read32(),
                None => {
                    let v32 = read32();
                    if self.plausible(v32.0, v32.1, v32.2, v32.3) {
                        self.wide_ts = Some(false);
                        v32
                    } else {
                        let v64 = read64();
                        if self.plausible(v64.0, v64.1, v64.2, v64.3) {
                            self.wide_ts = Some(true);
                            v64
                        } else {
                            self.wide_ts = Some(false);
                            v32
                        }
                    }
                }
            }
        }
    }

    pub(super) fn capture_to_raw(
        device: &str,
        count: Option<u32>,
        seconds: Option<u64>,
        filter: Option<&str>,
        sink: &mut dyn FnMut(RawFrame),
    ) -> Result<LiveStats, LiveError> {
        if let Some(f) = filter {
            if !f.trim().is_empty() {
                return Err(LiveError::Device(
                    "capture filters are not supported by sharkpipe-live v0.2".to_string(),
                ));
            }
        }
        let lib = Wpcap::load()?;
        let dev_c = CString::new(device)
            .map_err(|_| LiveError::Device("device name contains NUL byte".to_string()))?;
        let mut errbuf = [0u8; PCAP_ERRBUF_SIZE];
        let raw_handle = unsafe {
            (lib.open_live)(
                dev_c.as_ptr(),
                SNAPLEN,
                1,
                PCAP_TO_MS,
                errbuf.as_mut_ptr() as *mut c_char,
            )
        };
        if raw_handle.is_null() {
            let msg = cstr_buf(&errbuf);
            let msg = if msg.is_empty() {
                "pcap_open_live failed".to_string()
            } else {
                msg
            };
            return Err(classify_err(&msg));
        }
        let handle = HandleGuard {
            lib: &lib,
            handle: raw_handle,
        };
        let dlt = unsafe { (lib.datalink)(handle.handle) };
        let link_type = if dlt < 0 { 1u16 } else { dlt as u16 };

        // Require at least one limit; default to 100 packets when neither given.
        let count_limit: Option<u64> = match (count, seconds) {
            (None, None) => Some(100),
            _ => count.map(|c| c as u64),
        };
        let start = Instant::now();
        let deadline = seconds.map(|s| start + Duration::from_secs(s));

        let mut stats = LiveStats::default();
        let mut number = 1u32;
        let mut decoder = HeaderDecoder::new();

        loop {
            if let Some(limit) = count_limit {
                if stats.packets >= limit {
                    break;
                }
            }
            if let Some(d) = deadline {
                if Instant::now() >= d {
                    break;
                }
            }
            let mut hdr: *mut c_void = ptr::null_mut();
            let mut data: *const u8 = ptr::null();
            let rc = unsafe { (lib.next_ex)(handle.handle, &mut hdr, &mut data) };
            match rc {
                1 => {
                    if hdr.is_null() || data.is_null() {
                        continue;
                    }
                    let (mut sec, usec, caplen, len) = unsafe { decoder.decode(hdr) };
                    let caplen = caplen.min(MAX_CAPTURE_LEN);
                    let mut usec = usec.max(0) as i64;
                    if usec >= 1_000_000 {
                        sec += usec / 1_000_000;
                        usec %= 1_000_000;
                    }
                    let bytes = unsafe { std::slice::from_raw_parts(data, caplen as usize) };
                    let frame = RawFrame {
                        number,
                        ts_sec: sec,
                        ts_nsec: (usec as u32) * 1000,
                        captured_len: caplen,
                        original_len: len.max(caplen),
                        link_type,
                        interface_id: 0,
                        data: bytes.to_vec(),
                    };
                    stats.packets += 1;
                    stats.bytes += caplen as u64;
                    number = number.wrapping_add(1);
                    sink(frame);
                }
                0 => continue,
                -1 => {
                    let msg = unsafe {
                        let p = (lib.geterr)(handle.handle);
                        cstr_opt(p)
                    };
                    let msg = if msg.is_empty() {
                        "pcap_next_ex failed".to_string()
                    } else {
                        msg
                    };
                    return Err(classify_err(&msg));
                }
                -2 => break,
                other => {
                    return Err(LiveError::Device(format!(
                        "pcap_next_ex returned unexpected status {}",
                        other
                    )))
                }
            }
        }
        drop(handle);
        Ok(stats)
    }

    pub(super) fn capture_to_file(
        device: &str,
        out_path: &Path,
        count: Option<u32>,
        seconds: Option<u64>,
    ) -> Result<LiveStats, LiveError> {
        let mut frames: Vec<RawFrame> = Vec::new();
        let stats = capture_to_raw(device, count, seconds, None, &mut |f| frames.push(f))?;
        let bytes = sharkpipe_core::pcap::write_pcapng(&frames);
        std::fs::write(out_path, &bytes).map_err(|e| LiveError::Io(e.to_string()))?;
        Ok(stats)
    }
}
