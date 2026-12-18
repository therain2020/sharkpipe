//! Live capture through the platform's packet capture library.
//!
//! * Windows: dynamic `wpcap.dll` (Npcap) loading — pure std FFI, no import
//!   library or crate dependencies beyond sharkpipe-core.
//! * Unix: dynamically linked system `libpcap` (`#[link(name = "pcap")]`).
//!   The Unix backend is written to be structurally parallel to the Windows
//!   one, but it is NOT runtime-tested on Unix in this repository
//!   (development/CI machine is Windows). It was type-checked by compiling
//!   the module with `cfg(unix)` forced on the Windows host; runtime behavior
//!   (especially the `pcap_pkthdr` ABI probe) is unverified.
//!
//! Both backends support BPF capture filters (`pcap_compile` /
//! `pcap_setfilter` / `pcap_freecode`) and the crate provides rotated capture
//! to numbered pcapng files (`capture_to_files`).

use std::fmt;
use std::path::{Path, PathBuf};

mod rotate;

#[cfg(any(windows, unix))]
mod common;

#[cfg(windows)]
#[path = "imp_windows.rs"]
mod imp;

#[cfg(unix)]
#[path = "imp_unix.rs"]
mod imp;

#[cfg(not(any(windows, unix)))]
mod imp {
    use super::*;

    fn unavailable() -> LiveError {
        LiveError::Unavailable(
            "live capture is only supported on Windows (Npcap) and Unix (libpcap)".to_string(),
        )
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
        _filter: Option<&str>,
    ) -> Result<LiveStats, LiveError> {
        Err(unavailable())
    }
}

pub use rotate::numbered_capture_path;
pub use rotate::pcapng_frame_size;
pub use rotate::split_capture_name;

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
    /// Device open/capture errors, including invalid capture filters
    /// (`invalid capture filter: ...` with the library's error text).
    Device(String),
    Io(String),
    InvalidArgument(String),
}

impl fmt::Display for LiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LiveError::Unavailable(s) => write!(f, "live capture unavailable: {s}"),
            LiveError::Permission(s) => write!(f, "permission denied: {s}"),
            LiveError::Device(s) => write!(f, "device error: {s}"),
            LiveError::Io(s) => write!(f, "io error: {s}"),
            LiveError::InvalidArgument(s) => write!(f, "invalid argument: {s}"),
        }
    }
}

impl std::error::Error for LiveError {}

#[derive(Debug, Clone, Copy, Default)]
pub struct LiveStats {
    pub packets: u64,
    pub bytes: u64,
}

/// Options for [`capture_to_files`].
///
/// `filter` is a BPF capture filter (e.g. `"tcp port 443"`). Rotation is
/// enabled when any of `rotate_size`, `rotate_seconds` or `ring` is set;
/// without them the capture is written to `out_base` as a single file.
///
/// When rotation is enabled, files are numbered next to `out_base`:
/// `cap.pcapng` → `cap-00001.pcapng`, `cap-00002.pcapng`, ... (the `.pcapng`
/// or `.pcap` suffix is kept; numbering starts at 1).
#[derive(Debug, Clone, Default)]
pub struct CaptureConfig {
    /// Stop after this many packets.
    pub count: Option<u32>,
    /// Stop after this many seconds.
    pub seconds: Option<u64>,
    /// BPF capture filter.
    pub filter: Option<String>,
    /// Start a new file once the current one reaches this many bytes.
    pub rotate_size: Option<u64>,
    /// Start a new file once this many seconds have elapsed since the current
    /// file was opened (checked when the next packet arrives).
    pub rotate_seconds: Option<u64>,
    /// Keep at most this many files; older files written by this run are
    /// deleted as new ones are created.
    pub ring: Option<usize>,
}

impl CaptureConfig {
    /// True when any rotation/ring option is set.
    pub fn rotation_enabled(&self) -> bool {
        self.rotate_size.is_some() || self.rotate_seconds.is_some() || self.ring.is_some()
    }

    fn validate(&self) -> Result<(), LiveError> {
        if self.rotate_size == Some(0) {
            return Err(LiveError::InvalidArgument(
                "rotate size must be at least 1 byte".to_string(),
            ));
        }
        if self.rotate_seconds == Some(0) {
            return Err(LiveError::InvalidArgument(
                "rotate seconds must be at least 1".to_string(),
            ));
        }
        if self.ring == Some(0) {
            return Err(LiveError::InvalidArgument(
                "ring size must be at least 1 file".to_string(),
            ));
        }
        Ok(())
    }
}

/// One file produced by [`capture_to_files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureFile {
    pub path: PathBuf,
    pub packets: u64,
    /// Sum of captured packet bytes written to this file.
    pub bytes: u64,
    /// True when the ring buffer deleted this file after it was written.
    pub deleted: bool,
}

/// Result of [`capture_to_files`]: totals plus per-file entries in creation
/// order.
#[derive(Debug, Clone, Default)]
pub struct CaptureStats {
    pub packets: u64,
    pub bytes: u64,
    pub files: Vec<CaptureFile>,
}

impl CaptureStats {
    /// Files that still exist on disk, in creation order.
    pub fn kept_files(&self) -> Vec<&CaptureFile> {
        self.files.iter().filter(|f| !f.deleted).collect()
    }
}

/// Enumerate capture devices visible through the platform's pcap library.
pub fn devices() -> Result<Vec<LiveDevice>, LiveError> {
    imp::devices()
}

/// Capture packets from `device`, feeding each raw frame to `sink`.
///
/// `filter` is a BPF capture filter compiled with `pcap_compile` and applied
/// with `pcap_setfilter`; `None` or a blank string captures unfiltered. A
/// filter that fails to compile returns `LiveError::Device` with a message
/// starting `invalid capture filter: `. If neither `count` nor `seconds` is
/// set the capture stops after 100 packets.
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
///
/// `filter` is an optional BPF capture filter (see [`capture_to_raw`]).
pub fn capture_to_file(
    device: &str,
    out_path: &Path,
    count: Option<u32>,
    seconds: Option<u64>,
    filter: Option<&str>,
) -> Result<LiveStats, LiveError> {
    imp::capture_to_file(device, out_path, count, seconds, filter)
}

/// Capture packets from `device` with rotation and optional ring buffering.
///
/// Without rotation options (`rotate_size` / `rotate_seconds` / `ring` all
/// `None`) this behaves like [`capture_to_file`]: one file named exactly
/// `out_base`. With rotation, files are written as numbered siblings of
/// `out_base` (see [`CaptureConfig`] and [`numbered_capture_path`]).
pub fn capture_to_files(
    device: &str,
    out_base: &Path,
    cfg: &CaptureConfig,
) -> Result<CaptureStats, LiveError> {
    cfg.validate()?;
    let filter = cfg.filter.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if !cfg.rotation_enabled() {
        let stats = imp::capture_to_file(device, out_base, cfg.count, cfg.seconds, filter)?;
        return Ok(CaptureStats {
            packets: stats.packets,
            bytes: stats.bytes,
            files: vec![CaptureFile {
                path: out_base.to_path_buf(),
                packets: stats.packets,
                bytes: stats.bytes,
                deleted: false,
            }],
        });
    }
    let mut rot = rotate::Rotator::new(out_base, cfg);
    let stats = imp::capture_to_raw(device, cfg.count, cfg.seconds, filter, &mut |f| rot.push(f))?;
    let mut out = rot.finish()?;
    out.packets = stats.packets;
    out.bytes = stats.bytes;
    Ok(out)
}
