use sharkpipe_live::{
    capture_to_file, capture_to_files, capture_to_raw, devices, CaptureConfig, LiveDevice,
    LiveError,
};
use std::path::PathBuf;

fn temp_out(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sharkpipe-live-{}-{}.pcapng",
        tag,
        std::process::id()
    ))
}

/// Probe-style device selection shared by the live tests: returns None when
/// the pcap library is unavailable or no device is listed (test skips).
fn pick_device() -> Option<LiveDevice> {
    let devs = match devices() {
        Ok(v) => v,
        Err(LiveError::Unavailable(e)) => {
            println!("skip: pcap unavailable: {}", e);
            return None;
        }
        Err(LiveError::Permission(e)) => {
            println!("skip: device listing denied: {}", e);
            return None;
        }
        Err(e) => panic!("unexpected error from devices(): {}", e),
    };
    let is_virtual = |desc: &str| {
        let d = desc.to_ascii_lowercase();
        ["wan miniport", "bluetooth", "virtual", "tap", "tunnel", "zerotier"]
            .iter()
            .any(|k| d.contains(k))
    };
    let dev = devs
        .iter()
        .find(|d| d.loopback)
        .or_else(|| {
            devs.iter()
                .find(|d| !d.loopback && !is_virtual(&d.description))
        })
        .or_else(|| devs.iter().find(|d| !d.loopback))
        .or_else(|| devs.first())
        .cloned();
    if dev.is_none() {
        println!("skip: no capture devices");
    }
    dev
}

#[test]
fn devices_smoke() {
    match devices() {
        Ok(devs) => {
            println!("devices: {}", devs.len());
            for (i, d) in devs.iter().enumerate() {
                println!(
                    "  [{}] name={} loopback={} desc={:?}",
                    i, d.name, d.loopback, d.description
                );
            }
        }
        Err(LiveError::Unavailable(e)) => {
            println!("skip: wpcap unavailable: {}", e);
        }
        Err(LiveError::Permission(e)) => {
            println!("skip: device listing denied: {}", e);
        }
        Err(e) => panic!("unexpected error from devices(): {}", e),
    }
}

#[test]
fn capture_requires_device() {
    let out = temp_out("bad-dev");
    let res = capture_to_file(r"\Device\NPF_DOES_NOT_EXIST", &out, Some(1), Some(1), None);
    match res {
        // On unprivileged macOS runners opening /dev/bpf fails with Permission
        // before the (nonexistent) device name is ever validated.
        Err(LiveError::Device(_)) | Err(LiveError::Unavailable(_)) | Err(LiveError::Permission(_)) => {}
        other => panic!("expected Device/Unavailable/Permission error, got {:?}", other),
    }
    let _ = std::fs::remove_file(&out);
}

#[test]
fn capture_config_validation_rejects_zero_values() {
    let out = temp_out("bad-cfg");
    let dev = r"\Device\NPF_DOES_NOT_EXIST";
    // Validation runs before any device access, so these are deterministic
    // even without Npcap.
    let cases: [CaptureConfig; 3] = [
        CaptureConfig {
            ring: Some(0),
            ..CaptureConfig::default()
        },
        CaptureConfig {
            rotate_size: Some(0),
            ..CaptureConfig::default()
        },
        CaptureConfig {
            rotate_seconds: Some(0),
            ..CaptureConfig::default()
        },
    ];
    for cfg in cases {
        match capture_to_files(dev, &out, &cfg) {
            Err(LiveError::InvalidArgument(msg)) => {
                println!("rejected as expected: {}", msg);
            }
            other => panic!("expected InvalidArgument, got {:?}", other),
        }
    }
    let _ = std::fs::remove_file(&out);
}

#[test]
fn invalid_capture_filter_is_reported() {
    let Some(dev) = pick_device() else {
        return;
    };
    let res = capture_to_raw(
        &dev.name,
        Some(1),
        Some(1),
        Some("this is (not a valid bpf filter"),
        &mut |_| {},
    );
    match res {
        Err(LiveError::Device(msg)) if msg.contains("invalid capture filter") => {
            println!("invalid filter rejected: {}", msg);
        }
        Err(LiveError::Device(msg)) => {
            // Device could not be opened (e.g. Npcap without Administrator) —
            // the filter is compiled only after a successful open.
            println!("skip: device {} could not be opened: {}", dev.name, msg);
        }
        Err(LiveError::Permission(e)) | Err(LiveError::Unavailable(e)) => {
            println!("skip: {}", e);
        }
        other => panic!("expected invalid capture filter error, got {:?}", other),
    }
}

#[test]
fn valid_capture_filter_captures() {
    let Some(dev) = pick_device() else {
        return;
    };
    let mut count = 0u64;
    let res = capture_to_raw(&dev.name, Some(1), Some(1), Some("ip or arp"), &mut |_| {
        count += 1;
    });
    match res {
        Ok(stats) => {
            println!(
                "filtered capture on {}: {} packets, {} bytes",
                dev.name, stats.packets, stats.bytes
            );
            assert_eq!(stats.packets, count);
        }
        Err(LiveError::Permission(e)) => println!("skip: permission denied: {}", e),
        Err(LiveError::Device(msg)) => {
            // Typically a non-admin open failure; a filter failure would have
            // said "invalid capture filter" and is not acceptable here.
            assert!(
                !msg.contains("invalid capture filter"),
                "valid filter rejected: {}",
                msg
            );
            println!("skip: device {} could not be opened: {}", dev.name, msg);
        }
        Err(LiveError::Unavailable(e)) => println!("skip: {}", e),
        Err(e) => panic!("unexpected error: {}", e),
    }
}

#[test]
#[ignore = "needs Npcap + Administrator privileges and live traffic"]
fn real_capture_roundtrip() {
    let Some(dev) = pick_device() else {
        return;
    };
    println!("capturing on {} ({})", dev.name, dev.description);
    // On the loopback device, generate traffic so the timestamp/length decoding
    // is actually exercised.
    let mut traffic = None;
    if dev.loopback {
        traffic = std::process::Command::new("ping")
            .args(["-n", "6", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok();
    }
    let out = temp_out("real");
    let stats = match capture_to_file(&dev.name, &out, Some(10), Some(3), None) {
        Ok(s) => s,
        Err(LiveError::Permission(e)) => {
            println!("skip: permission denied (run as Administrator): {}", e);
            if let Some(mut c) = traffic.take() {
                let _ = c.kill();
            }
            return;
        }
        Err(e) => panic!("capture failed: {}", e),
    };
    if let Some(mut c) = traffic.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    println!(
        "captured {} packets, {} bytes -> {}",
        stats.packets,
        stats.bytes,
        out.display()
    );
    let bytes = std::fs::read(&out).expect("read output pcapng");
    let frames = sharkpipe_core::pcap::read_frames(&bytes).expect("parse output pcapng");
    assert_eq!(frames.len() as u64, stats.packets);
    let mut total = 0u64;
    for (i, f) in frames.iter().enumerate() {
        assert_eq!(f.number as usize, i + 1);
        assert!(
            (946_684_800..=4_102_444_800).contains(&f.ts_sec),
            "frame {} has implausible ts_sec {} (timeval ABI mismatch?)",
            f.number,
            f.ts_sec
        );
        assert!(f.ts_nsec < 1_000_000_000);
        assert_eq!(f.data.len() as u32, f.captured_len);
        assert!(f.captured_len <= f.original_len);
        assert_eq!(f.link_type, frames[0].link_type);
        total += f.captured_len as u64;
        if i < 3 {
            println!(
                "  frame {}: ts={}.{:09} caplen={} len={} link_type={}",
                f.number, f.ts_sec, f.ts_nsec, f.captured_len, f.original_len, f.link_type
            );
        }
    }
    assert_eq!(total, stats.bytes);
    let _ = std::fs::remove_file(&out);

    // Optionally: run core dissection over the captured frames to prove the
    // file is usable end-to-end.
    let cap = sharkpipe_core::Capture::from_bytes("live.pcapng", &bytes).expect("dissect query");
    println!(
        "core dissected {} frames, invariants ok={}",
        cap.frames.len(),
        cap.invariants.ok
    );
}
