//! Tests for the v0.3 `live` subcommand extensions: BPF filter, rotation
//! flags and their validation. None of these require Npcap/privileges; the
//! one test that touches a real device skips gracefully when none is usable.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sharkpipe"))
        .args(args)
        .output()
        .expect("failed to run sharkpipe")
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn live_help_lists_capture_control_flags() {
    let out = run(&["live", "--help"]);
    let stderr = stderr_of(&out);
    let stdout = stdout_of(&out);
    assert!(out.status.success(), "live --help failed: {}", stderr);
    for flag in [
        "--iface",
        "--count",
        "--seconds",
        "--out",
        "--summary",
        "--filter",
        "--rotate-size",
        "--rotate-seconds",
        "--ring",
    ] {
        assert!(stdout.contains(flag), "help missing {}:\n{}", flag, stdout);
    }
    assert!(
        stdout.contains("rotate-duration"),
        "help should mention the rotate-duration alias:\n{}",
        stdout
    );
    assert!(
        stdout.contains("BPF"),
        "help should describe the BPF filter:\n{}",
        stdout
    );
}

#[test]
fn live_invalid_rotate_size_is_rejected() {
    for bad in ["abc", "12X", "", "0", "0K", "K"] {
        let out = run(&["live", "--rotate-size", bad]);
        let stderr = stderr_of(&out);
        assert_eq!(
            out.status.code(),
            Some(1),
            "--rotate-size '{}' should fail with exit 1, stderr: {}",
            bad,
            stderr
        );
        assert!(
            stderr.to_lowercase().contains("rotate-size"),
            "--rotate-size '{}' error should name the flag, got: {}",
            bad,
            stderr
        );
    }
}

#[test]
fn live_invalid_ring_and_seconds_are_rejected() {
    let out = run(&["live", "--ring", "0"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr);
    assert!(
        stderr.to_lowercase().contains("ring"),
        "error should name --ring, got: {}",
        stderr
    );

    let out = run(&["live", "--rotate-seconds", "0"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr);
    assert!(
        stderr.to_lowercase().contains("rotate-seconds"),
        "error should name --rotate-seconds, got: {}",
        stderr
    );
}

#[test]
fn live_rejects_bad_rotate_seconds_syntax() {
    let out = run(&["live", "--rotate-seconds", "soon"]);
    assert!(
        !out.status.success(),
        "non-numeric --rotate-seconds must fail"
    );
    assert!(!stderr_of(&out).trim().is_empty());
}

#[test]
fn live_filter_flag_is_accepted_by_parser() {
    // Without a usable device this fails at device open/listing, never with a
    // clap "unexpected argument" error.
    let out = run(&[
        "live",
        "--iface",
        r"\Device\NPF_DOES_NOT_EXIST",
        "--filter",
        "tcp port 80",
        "--count",
        "1",
        "--seconds",
        "1",
        "--out",
        "sharkpipe-cli-live-unused.pcapng",
        "--rotate-size",
        "1M",
        "--rotate-seconds",
        "5",
        "--ring",
        "3",
    ]);
    let stderr = stderr_of(&out);
    assert!(
        !stderr.contains("unexpected argument") && !stderr.contains("invalid value"),
        "clap should accept the new live flags, got: {}",
        stderr
    );
    // Clap parse errors exit with code 2; runtime failures exit with code 1.
    assert_ne!(
        out.status.code(),
        Some(2),
        "clap rejected the new live flags: {}",
        stderr
    );
    let _ = std::fs::remove_file("sharkpipe-cli-live-unused.pcapng");
}

#[test]
fn live_invalid_filter_on_real_device() {
    // Probe for a usable device; skip when pcap is unavailable or the device
    // cannot be opened/listed in this environment.
    let devs = run(&["live"]);
    if !devs.status.success() || stdout_of(&devs).trim().is_empty() {
        println!(
            "skip: no capture devices available: {}",
            stderr_of(&devs).trim()
        );
        return;
    }
    let out_path = std::env::temp_dir().join(format!(
        "sharkpipe-cli-live-filter-{}-{}.pcapng",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let out_str = out_path.to_string_lossy().to_string();
    let out = run(&[
        "live",
        "--iface",
        "0",
        "--filter",
        "this is (not a valid bpf filter",
        "--count",
        "1",
        "--seconds",
        "1",
        "--out",
        &out_str,
    ]);
    let stderr = stderr_of(&out).to_lowercase();
    if out.status.success() {
        panic!("invalid BPF filter unexpectedly succeeded");
    }
    if stderr.contains("invalid capture filter") {
        println!("ok: invalid filter rejected: {}", stderr.trim());
    } else {
        // Device could not be opened (e.g. non-admin Npcap) — filter compile
        // only runs after a successful open.
        println!("skip: device not usable here: {}", stderr.trim());
    }
    let _ = std::fs::remove_file(&out_path);
}
