//! Rotation logic for live capture: numbered pcapng files with size/time
//! rotation triggers and an optional ring that keeps at most N files.
//!
//! Safety: the ring buffer ONLY deletes files that this run itself wrote and
//! flushed (tracked in `Rotator::created`); it never deletes a pre-existing
//! file that it did not create, regardless of naming.

use crate::{CaptureConfig, CaptureFile, CaptureStats, LiveError};
use sharkpipe_core::pcap::write_pcapng;
use sharkpipe_core::RawFrame;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// `write_pcapng` fixed per-file bytes: section header block (28) + one
/// interface description block (32).
const PCAPNG_FILE_OVERHEAD: u64 = 60;

/// Bytes that `write_pcapng` emits for one frame's enhanced packet block:
/// 12 bytes block header/trailer + 20 bytes fixed EPB fields + padded data.
pub fn pcapng_frame_size(data_len: usize) -> u64 {
    32 + ((data_len as u64 + 3) & !3)
}

/// Split `out_base`'s file name into (stem, extension). A trailing `.pcapng`
/// or `.pcap` suffix (ASCII, case-insensitive) is recognized; anything else
/// is treated as having no extension. The original suffix spelling is kept in
/// the returned extension so numbering preserves it.
pub fn split_capture_name(out_base: &Path) -> (String, String) {
    let name = out_base
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "capture".to_string());
    let lower = name.to_ascii_lowercase();
    for ext in [".pcapng", ".pcap"] {
        if lower.ends_with(ext) {
            let keep = name.len() - ext.len();
            let stem = &name[..keep];
            let stem = if stem.is_empty() { "capture" } else { stem };
            return (stem.to_string(), name[keep..].to_string());
        }
    }
    let stem = if name.is_empty() {
        "capture".to_string()
    } else {
        name
    };
    (stem, String::new())
}

/// Deterministic numbered file name for rotation:
/// `dir/cap.pcapng` + 1 → `dir/cap-00001.pcapng`; `dir/cap.pcap` + 2 →
/// `dir/cap-00002.pcap`; `dir/cap` + 1 → `dir/cap-00001` (no extension).
pub fn numbered_capture_path(out_base: &Path, index: u64) -> PathBuf {
    let (stem, ext) = split_capture_name(out_base);
    let file = format!("{}-{:05}{}", stem, index, ext);
    match out_base.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(file),
        _ => PathBuf::from(file),
    }
}

struct CurrentFile {
    path: PathBuf,
    frames: Vec<RawFrame>,
    /// Estimated encoded pcapng size of this file so far (header + frames).
    file_bytes: u64,
    /// Sum of captured packet bytes.
    data_bytes: u64,
    opened: Instant,
}

/// Push-based rotator: feed frames with `push`, then call `finish`.
pub(crate) struct Rotator {
    out_base: PathBuf,
    rotate_size: Option<u64>,
    rotate_seconds: Option<u64>,
    ring: Option<usize>,
    next_index: u64,
    current: Option<CurrentFile>,
    /// Files this run has written (and not yet evicted), oldest first.
    /// The ring buffer only ever deletes paths from this list.
    created: VecDeque<PathBuf>,
    files: Vec<CaptureFile>,
    packets: u64,
    bytes: u64,
    error: Option<LiveError>,
}

impl Rotator {
    pub(crate) fn new(out_base: &Path, cfg: &CaptureConfig) -> Self {
        Rotator {
            out_base: out_base.to_path_buf(),
            rotate_size: cfg.rotate_size,
            rotate_seconds: cfg.rotate_seconds,
            ring: cfg.ring,
            next_index: 1,
            current: None,
            created: VecDeque::new(),
            files: Vec::new(),
            packets: 0,
            bytes: 0,
            error: None,
        }
    }

    pub(crate) fn push(&mut self, frame: RawFrame) {
        if self.error.is_some() {
            return;
        }
        let now = Instant::now();
        // Time-based rotation: measured since the current file was opened; the
        // frame that arrives after the interval goes into the next file.
        if let Some(cur) = &self.current {
            if !cur.frames.is_empty() {
                if let Some(secs) = self.rotate_seconds {
                    if now.duration_since(cur.opened) >= Duration::from_secs(secs) {
                        self.flush_current();
                        if self.error.is_some() {
                            return;
                        }
                    }
                }
            }
        }
        if self.current.is_none() {
            if let Err(e) = self.open_next() {
                self.error = Some(e);
                return;
            }
        }
        let Some(cur) = self.current.as_mut() else {
            return;
        };
        cur.data_bytes += frame.data.len() as u64;
        cur.file_bytes += pcapng_frame_size(frame.data.len());
        cur.frames.push(frame);
        // Size-based rotation: the file that reached the limit is flushed and
        // the next frame opens a fresh file.
        if let Some(limit) = self.rotate_size {
            if cur.file_bytes >= limit {
                self.flush_current();
            }
        }
    }

    fn open_next(&mut self) -> Result<(), LiveError> {
        let path = numbered_capture_path(&self.out_base, self.next_index);
        self.next_index += 1;
        if let Some(n) = self.ring {
            while self.created.len() >= n {
                let Some(old) = self.created.pop_front() else {
                    break;
                };
                match std::fs::remove_file(&old) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(LiveError::Io(format!(
                            "failed to remove rotated file {}: {}",
                            old.display(),
                            e
                        )))
                    }
                }
                for f in self.files.iter_mut() {
                    if f.path == old {
                        f.deleted = true;
                    }
                }
            }
        }
        self.current = Some(CurrentFile {
            path,
            frames: Vec::new(),
            file_bytes: PCAPNG_FILE_OVERHEAD,
            data_bytes: 0,
            opened: Instant::now(),
        });
        Ok(())
    }

    fn flush_current(&mut self) {
        let Some(cur) = self.current.take() else {
            return;
        };
        if cur.frames.is_empty() {
            return;
        }
        let encoded = write_pcapng(&cur.frames);
        match std::fs::write(&cur.path, &encoded) {
            Ok(()) => {
                self.packets += cur.frames.len() as u64;
                self.bytes += cur.data_bytes;
                self.created.push_back(cur.path.clone());
                self.files.push(CaptureFile {
                    path: cur.path,
                    packets: cur.frames.len() as u64,
                    bytes: cur.data_bytes,
                    deleted: false,
                });
            }
            Err(e) => {
                self.error = Some(LiveError::Io(format!(
                    "failed to write {}: {}",
                    cur.path.display(),
                    e
                )));
            }
        }
    }

    pub(crate) fn finish(mut self) -> Result<CaptureStats, LiveError> {
        if self.error.is_none() {
            self.flush_current();
        }
        if let Some(e) = self.error {
            return Err(e);
        }
        Ok(CaptureStats {
            packets: self.packets,
            bytes: self.bytes,
            files: self.files,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sharkpipe-live-rot-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn frame(number: u32, len: usize) -> RawFrame {
        RawFrame {
            number,
            ts_sec: 1_700_000_000 + number as i64,
            ts_nsec: 0,
            captured_len: len as u32,
            original_len: len as u32,
            link_type: 1,
            interface_id: 0,
            data: vec![0xab; len],
        }
    }

    #[test]
    fn numbered_paths_strip_known_extensions() {
        assert_eq!(
            numbered_capture_path(Path::new("cap.pcapng"), 1),
            PathBuf::from("cap-00001.pcapng")
        );
        assert_eq!(
            numbered_capture_path(Path::new("cap.pcapng"), 12),
            PathBuf::from("cap-00012.pcapng")
        );
        assert_eq!(
            numbered_capture_path(Path::new("out/cap.pcap"), 3),
            PathBuf::from("out/cap-00003.pcap")
        );
        assert_eq!(
            numbered_capture_path(Path::new("cap"), 1),
            PathBuf::from("cap-00001")
        );
        assert_eq!(
            numbered_capture_path(Path::new("dir/sub/cap.PCAPNG"), 7),
            PathBuf::from("dir/sub/cap-00007.PCAPNG")
        );
        // more than 5 digits: width is a minimum, not a truncation
        assert_eq!(
            numbered_capture_path(Path::new("cap.pcapng"), 123456),
            PathBuf::from("cap-123456.pcapng")
        );
        assert_eq!(
            split_capture_name(Path::new("x/foo.pcapng")),
            ("foo".to_string(), ".pcapng".to_string())
        );
        assert_eq!(
            split_capture_name(Path::new("x/foo.bar")),
            ("foo.bar".to_string(), String::new())
        );
    }

    #[test]
    fn frame_size_matches_writer() {
        for len in [0usize, 1, 2, 3, 4, 5, 17, 64, 1514] {
            let fr = frame(1, len);
            let encoded = write_pcapng(&[fr]).len() as u64;
            // write_pcapng always emits SHB (28) + IDB (32) + one EPB.
            assert_eq!(
                encoded,
                PCAPNG_FILE_OVERHEAD + pcapng_frame_size(len),
                "len {}",
                len
            );
        }
    }

    #[test]
    fn rotate_by_size_splits_and_writes_files() {
        let dir = tmp_dir("size");
        let base = dir.join("cap.pcapng");
        let mut cfg = CaptureConfig::default();
        cfg.rotate_size = Some(PCAPNG_FILE_OVERHEAD + pcapng_frame_size(100) * 3);
        let mut rot = Rotator::new(&base, &cfg);
        for i in 1..=10u32 {
            rot.push(frame(i, 100));
        }
        let stats = rot.finish().expect("finish");
        assert_eq!(stats.packets, 10);
        assert_eq!(stats.bytes, 1000);
        assert_eq!(stats.files.len(), 4); // 3 + 3 + 3 + 1
        assert!(stats.files.iter().all(|f| !f.deleted));
        assert_eq!(stats.files[0].path, dir.join("cap-00001.pcapng"));
        assert_eq!(stats.files[3].path, dir.join("cap-00004.pcapng"));
        let mut total = 0usize;
        for f in &stats.files {
            let bytes = std::fs::read(&f.path).expect("read rotated file");
            let frames = sharkpipe_core::pcap::read_frames(&bytes).expect("parse pcapng");
            assert_eq!(frames.len() as u64, f.packets);
            total += frames.len();
        }
        assert_eq!(total, 10);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            4,
            "no extra files"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ring_keeps_at_most_n_and_deletes_only_own_files() {
        let dir = tmp_dir("ring");
        let base = dir.join("cap.pcapng");
        // A pre-existing file this run will never create (index 9) must
        // survive even though it sits in the same directory.
        let foreign = dir.join("cap-00009.pcapng");
        std::fs::write(&foreign, b"not ours").unwrap();
        let mut cfg = CaptureConfig::default();
        cfg.rotate_size = Some(PCAPNG_FILE_OVERHEAD + pcapng_frame_size(64) * 2);
        cfg.ring = Some(2);
        let mut rot = Rotator::new(&base, &cfg);
        for i in 1..=8u32 {
            rot.push(frame(i, 64));
        }
        let stats = rot.finish().expect("finish");
        // 2 frames/file → 4 files created (indices 1..4), only the last 2 kept.
        assert_eq!(stats.files.len(), 4);
        assert!(stats.files[0].deleted);
        assert!(stats.files[1].deleted);
        assert!(!stats.files[2].deleted);
        assert!(!stats.files[3].deleted);
        assert_eq!(stats.files[2].path, dir.join("cap-00003.pcapng"));
        assert_eq!(stats.files[3].path, dir.join("cap-00004.pcapng"));
        assert!(!dir.join("cap-00001.pcapng").exists());
        assert!(!dir.join("cap-00002.pcapng").exists());
        assert!(dir.join("cap-00003.pcapng").exists());
        assert!(dir.join("cap-00004.pcapng").exists());
        assert!(foreign.exists(), "foreign file must not be deleted");
        assert_eq!(std::fs::read(&foreign).unwrap(), b"not ours");
        let kept: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(kept.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotate_by_time_splits_files() {
        let dir = tmp_dir("time");
        let base = dir.join("cap.pcapng");
        let mut cfg = CaptureConfig::default();
        cfg.rotate_seconds = Some(2);
        let mut rot = Rotator::new(&base, &cfg);
        rot.push(frame(1, 64));
        // Pretend the first file was opened well over the interval ago.
        rot.current.as_mut().unwrap().opened = Instant::now() - Duration::from_secs(10);
        rot.push(frame(2, 64));
        let stats = rot.finish().expect("finish");
        assert_eq!(stats.files.len(), 2);
        assert_eq!(stats.files[0].path, dir.join("cap-00001.pcapng"));
        assert_eq!(stats.files[0].packets, 1);
        assert_eq!(stats.files[1].path, dir.join("cap-00002.pcapng"));
        assert_eq!(stats.files[1].packets, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_frames_creates_no_files() {
        let dir = tmp_dir("empty");
        let base = dir.join("cap.pcapng");
        let mut cfg = CaptureConfig::default();
        cfg.rotate_size = Some(1000);
        let rot = Rotator::new(&base, &cfg);
        let stats = rot.finish().expect("finish");
        assert_eq!(stats.packets, 0);
        assert!(stats.files.is_empty());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
