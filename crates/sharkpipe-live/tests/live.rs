use sharkpipe_live::{capture_to_file, devices, LiveError};
use std::path::PathBuf;

fn temp_out(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sharkpipe-live-{}-{}.pcapng",
        tag,
        std::process::id()
    ))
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
    let res = capture_to_file(r"\Device\NPF_DOES_NOT_EXIST", &out, Some(1), Some(1));
    match res {
        Err(LiveError::Device(_)) | Err(LiveError::Unavailable(_)) => {}
        other => panic!("expected Device/Unavailable error, got {:?}", other),
    }
    let _ = std::fs::remove_file(&out);
}

#[test]
#[ignore = "needs Npcap + Administrator privileges and live traffic"]
fn real_capture_roundtrip() {
    let devs = match devices() {
        Ok(v) => v,
        Err(e) => {
            println!("skip: devices() failed: {}", e);
            return;
        }
    };
    let is_virtual = |desc: &str| {
        let d = desc.to_ascii_lowercase();
        ["wan miniport", "bluetooth", "virtual", "tap", "tunnel", "zerotier"]
            .iter()
            .any(|k| d.contains(k))
    };
    let Some(dev) = devs
        .iter()
        .find(|d| d.loopback)
        .or_else(|| {
            devs.iter()
                .find(|d| !d.loopback && !is_virtual(&d.description))
        })
        .or_else(|| devs.iter().find(|d| !d.loopback))
        .or_else(|| devs.first())
    else {
        println!("skip: no capture devices");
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
    let stats = match capture_to_file(&dev.name, &out, Some(10), Some(3)) {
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
