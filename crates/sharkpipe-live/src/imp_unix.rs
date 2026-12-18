//! Unix backend: dynamically linked system libpcap (`-lpcap`).
//!
//! NOTE: this module is NOT runtime-tested on Unix in this repository (the
//! development machine is Windows; the file is not compiled there). It is
//! written to be structurally parallel to `imp_windows.rs`; its syntax/types
//! were checked by compiling it with `cfg(unix)` forced on the Windows host.
//! Before trusting it on a real Unix host, build with
//! `cargo test -p sharkpipe-live` there and run the `#[ignore]`d live-gated
//! tests with sufficient privileges (root / CAP_NET_RAW).

use super::common::*;
use super::{LiveDevice, LiveError, LiveStats};
use sharkpipe_core::RawFrame;
use std::ffi::{c_char, c_int, c_void, CString};
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

#[link(name = "pcap")]
extern "C" {
    fn pcap_findalldevs(alldevs: *mut *mut PcapIf, errbuf: *mut c_char) -> c_int;
    fn pcap_freealldevs(alldevs: *mut PcapIf);
    fn pcap_open_live(
        device: *const c_char,
        snaplen: c_int,
        promisc: c_int,
        to_ms: c_int,
        errbuf: *mut c_char,
    ) -> *mut PcapT;
    fn pcap_next_ex(
        p: *mut PcapT,
        pkt_header: *mut *mut c_void,
        pkt_data: *mut *const u8,
    ) -> c_int;
    fn pcap_close(p: *mut PcapT);
    fn pcap_geterr(p: *mut PcapT) -> *const c_char;
    fn pcap_datalink(p: *mut PcapT) -> c_int;
    fn pcap_compile(
        p: *mut PcapT,
        fp: *mut BpfProgram,
        filter: *const c_char,
        optimize: c_int,
        netmask: u32,
    ) -> c_int;
    fn pcap_setfilter(p: *mut PcapT, fp: *mut BpfProgram) -> c_int;
    fn pcap_freecode(fp: *mut BpfProgram);
}

struct DevList {
    head: *mut PcapIf,
}

impl Drop for DevList {
    fn drop(&mut self) {
        unsafe {
            if !self.head.is_null() {
                pcap_freealldevs(self.head);
            }
        }
    }
}

pub(super) fn devices() -> Result<Vec<LiveDevice>, LiveError> {
    let mut errbuf = [0u8; PCAP_ERRBUF_SIZE];
    let mut alldevs: *mut PcapIf = ptr::null_mut();
    let rc = unsafe { pcap_findalldevs(&mut alldevs, errbuf.as_mut_ptr() as *mut c_char) };
    if rc != 0 {
        let msg = cstr_buf(&errbuf);
        let msg = if msg.is_empty() {
            "pcap_findalldevs failed".to_string()
        } else {
            msg
        };
        return Err(classify_err(&msg));
    }
    let list = DevList { head: alldevs };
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

struct HandleGuard {
    handle: *mut PcapT,
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        unsafe {
            pcap_close(self.handle);
        }
    }
}

/// Compile `filter` (BPF text) and install it on the open handle.
/// Returns `Device("invalid capture filter: <pcap_geterr>")` on compile failure.
fn apply_filter(handle: *mut PcapT, filter: Option<&str>) -> Result<(), LiveError> {
    let Some(text) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let c = CString::new(text)
        .map_err(|_| LiveError::Device("capture filter contains NUL byte".to_string()))?;
    let mut prog = empty_bpf_program();
    let rc = unsafe { pcap_compile(handle, &mut prog, c.as_ptr(), 1, PCAP_NETMASK_UNKNOWN) };
    if rc != 0 {
        let msg = unsafe { cstr_opt(pcap_geterr(handle)) };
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
    let rc = unsafe { pcap_setfilter(handle, &mut prog) };
    let err_msg = if rc != 0 {
        let msg = unsafe { cstr_opt(pcap_geterr(handle)) };
        Some(if msg.is_empty() {
            "pcap_setfilter failed".to_string()
        } else {
            msg
        })
    } else {
        None
    };
    unsafe { pcap_freecode(&mut prog) };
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
    let dev_c = CString::new(device)
        .map_err(|_| LiveError::Device("device name contains NUL byte".to_string()))?;
    let mut errbuf = [0u8; PCAP_ERRBUF_SIZE];
    let raw_handle = unsafe {
        pcap_open_live(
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
        handle: raw_handle,
    };

    apply_filter(handle.handle, filter)?;

    let dlt = unsafe { pcap_datalink(handle.handle) };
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
    let mut decoder = HeaderDecoder::unix();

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
        let rc = unsafe { pcap_next_ex(handle.handle, &mut hdr, &mut data) };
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
                let msg = unsafe { cstr_opt(pcap_geterr(handle.handle)) };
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
