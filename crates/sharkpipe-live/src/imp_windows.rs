//! Windows backend: dynamic loading of Npcap's `wpcap.dll`.

use super::common::*;
use super::{LiveDevice, LiveError, LiveStats};
use sharkpipe_core::RawFrame;
use std::ffi::{c_char, c_int, c_void, CString};
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(h: *mut c_void, name: *const c_char) -> *mut c_void;
    fn FreeLibrary(h: *mut c_void) -> i32;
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
type FnCompile =
    unsafe extern "system" fn(*mut PcapT, *mut BpfProgram, *const c_char, c_int, u32) -> c_int;
type FnSetFilter = unsafe extern "system" fn(*mut PcapT, *mut BpfProgram) -> c_int;
type FnFreeCode = unsafe extern "system" fn(*mut BpfProgram);

struct Wpcap {
    h: *mut c_void,
    findalldevs: FnFindAllDevs,
    freealldevs: FnFreeAllDevs,
    open_live: FnOpenLive,
    next_ex: FnNextEx,
    close: FnClose,
    geterr: FnGetErr,
    datalink: FnDataLink,
    compile: FnCompile,
    setfilter: FnSetFilter,
    freecode: FnFreeCode,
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
        compile: sym(h, b"pcap_compile\0")?,
        setfilter: sym(h, b"pcap_setfilter\0")?,
        freecode: sym(h, b"pcap_freecode\0")?,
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
                name: crate::common::cstr_opt(iface.name),
                description: crate::common::cstr_opt(iface.description),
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

/// Compile `filter` (BPF text) and install it on the open handle.
/// Returns `Device("invalid capture filter: <pcap_geterr>")` on compile failure.
fn apply_filter(lib: &Wpcap, handle: *mut PcapT, filter: Option<&str>) -> Result<(), LiveError> {
    let Some(text) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let c = CString::new(text)
        .map_err(|_| LiveError::Device("capture filter contains NUL byte".to_string()))?;
    let mut prog = empty_bpf_program();
    let rc = unsafe { (lib.compile)(handle, &mut prog, c.as_ptr(), 1, PCAP_NETMASK_UNKNOWN) };
    if rc != 0 {
        let msg = unsafe { cstr_opt((lib.geterr)(handle)) };
        let msg = if msg.is_empty() {
            "pcap_compile failed".to_string()
        } else {
            msg
        };
        return Err(LiveError::Device(format!(
            "invalid capture filter: {}",
            msg
        )));
    }
    let rc = unsafe { (lib.setfilter)(handle, &mut prog) };
    let err_msg = if rc != 0 {
        let msg = unsafe { cstr_opt((lib.geterr)(handle)) };
        Some(if msg.is_empty() {
            "pcap_setfilter failed".to_string()
        } else {
            msg
        })
    } else {
        None
    };
    unsafe { (lib.freecode)(&mut prog) };
    if let Some(msg) = err_msg {
        return Err(LiveError::Device(format!(
            "failed to set capture filter: {}",
            msg
        )));
    }
    Ok(())
}

pub(super) fn capture_to_raw(
    device: &str,
    count: Option<u32>,
    seconds: Option<u64>,
    filter: Option<&str>,
    sink: &mut dyn FnMut(RawFrame),
) -> Result<LiveStats, LiveError> {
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

    // BPF capture filter: compile + set (freed immediately after setfilter).
    apply_filter(&lib, handle.handle, filter)?;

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
    let mut decoder = HeaderDecoder::windows();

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
                let (sec, usec, caplen, len) = unsafe { decoder.decode(hdr) };
                let caplen = caplen.min(MAX_CAPTURE_LEN);
                let raw = unsafe { std::slice::from_raw_parts(data, caplen as usize) };
                let frame = build_frame(number, sec, usec, caplen, len, link_type, raw);
                stats.packets += 1;
                stats.bytes += caplen as u64;
                number = number.wrapping_add(1);
                sink(frame);
            }
            0 => continue,
            -1 => {
                let msg = unsafe { cstr_opt((lib.geterr)(handle.handle)) };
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
    filter: Option<&str>,
) -> Result<LiveStats, LiveError> {
    let mut frames: Vec<RawFrame> = Vec::new();
    let stats = capture_to_raw(device, count, seconds, filter, &mut |f| frames.push(f))?;
    let bytes = sharkpipe_core::pcap::write_pcapng(&frames);
    std::fs::write(out_path, &bytes).map_err(|e| LiveError::Io(e.to_string()))?;
    Ok(stats)
}
