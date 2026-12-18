use sharkpipe_core::pcap::write_pcapng;
use sharkpipe_core::RawFrame;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sharkpipe"))
        .args(args)
        .output()
        .expect("failed to run sharkpipe")
}

fn escape_script_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn checksum16(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an ethernet + IPv4 + TCP frame.
fn tcp_frame(src_port: u16, dst_port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut tcp = Vec::new();
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(0x50); // data offset 5 words
    tcp.push(flags);
    tcp.extend_from_slice(&64240u16.to_be_bytes()); // window
    tcp.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    tcp.extend_from_slice(&0u16.to_be_bytes()); // urgent
    tcp.extend_from_slice(payload);

    let src_ip = [10u8, 0, 0, 1];
    let dst_ip = [10u8, 0, 0, 2];
    let total_len = (20 + tcp.len()) as u16;
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&1u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    ip[8] = 64;
    ip[9] = 6; // TCP
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = checksum16(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // TCP checksum with pseudo header.
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let tcp_csum = checksum16(&pseudo);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x02]); // dst mac
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01]); // src mac
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&tcp);
    frame
}

fn write_tiny_capture() -> PathBuf {
    let f1 = tcp_frame(40000, 80, 1000, 0, 0x02 /* SYN */, &[]);
    let f2 = tcp_frame(80, 40000, 2000, 1001, 0x12 /* SYN|ACK */, &[]);
    let f3 = tcp_frame(40000, 80, 1001, 2001, 0x18 /* PSH|ACK */, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let raw: Vec<RawFrame> = [f1, f2, f3]
        .iter()
        .enumerate()
        .map(|(i, data)| RawFrame {
            number: (i + 1) as u32,
            ts_sec: 1_700_000_000 + i as i64,
            ts_nsec: 123_456_789,
            captured_len: data.len() as u32,
            original_len: data.len() as u32,
            link_type: 1,
            interface_id: 0,
            data: data.clone(),
        })
        .collect();
    let bytes = write_pcapng(&raw);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "sharkpipe-cli-test-{}-{}.pcapng",
        std::process::id(),
        nanos
    ));
    std::fs::write(&path, &bytes).expect("write temp pcapng");
    path
}

#[test]
fn inspect_dsl_succeeds() {
    let out = run(&["inspect", "dsl"]);
    assert!(
        out.status.success(),
        "inspect dsl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.trim().is_empty(), "inspect dsl must print docs");
}

#[test]
fn inspect_topics_succeeds() {
    let out = run(&["inspect", "topics"]);
    assert!(
        out.status.success(),
        "inspect topics failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.trim().is_empty(), "inspect topics must print topics");
}

#[test]
fn eval_without_capture_errors() {
    let out = run(&["eval", "-e", "summary()"]);
    assert_eq!(out.status.code(), Some(1), "runtime error should exit with code 1");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.to_lowercase().contains("error"),
        "stderr should mention error, got: {}",
        stderr
    );
}

#[test]
fn eval_reads_stdin() {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_sharkpipe"))
        .args(["eval", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"inspect_missing_command()")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    // bogus command -> eval error exit 1 (the script was read from stdin)
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).to_lowercase().contains("error"));
}

#[test]
fn summary_and_eval_json_on_capture() {
    let path = write_tiny_capture();
    let path_str = path.to_string_lossy().to_string();

    let out = run(&["summary", &path_str]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "summary failed: {}", stderr);
    let lower = stdout.to_lowercase();
    assert!(
        lower.contains("3 frames") || lower.contains("opened") || lower.contains("summary"),
        "summary text should describe the opened capture, got: {}",
        stdout
    );
    assert!(
        !stdout.trim().is_empty(),
        "summary must print human-readable text"
    );

    let script = format!("open(\"{}\") | summary()", escape_script_string(&path_str));
    let out = run(&["eval", "-e", &script, "--json"]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "eval --json failed: {}", stderr);
    let data: serde_json::Value =
        serde_json::from_str(&stdout).expect("eval --json stdout must be valid JSON");
    assert!(
        data.get("frames").is_some(),
        "summary JSON should have 'frames', got: {}",
        stdout
    );
    assert_eq!(data["frames"], 3);

    // positional script form works too
    let out = run(&["eval", &script]);
    assert!(
        out.status.success(),
        "eval positional failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn list_subcommand_builds_pipe_script() {
    let path = write_tiny_capture();
    let path_str = path.to_string_lossy().to_string();

    // default fields + limit, JSON output
    let out = run(&["list", &path_str, "--json", "--limit", "2"]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "list --json failed: {}", stderr);
    let data: serde_json::Value =
        serde_json::from_str(&stdout).expect("list --json stdout must be valid JSON");
    assert!(data.is_object(), "list data should be an object");

    // explicit filter + fields
    let out = run(&[
        "list",
        &path_str,
        "--filter",
        "tcp.port == 80",
        "--fields",
        "frame, ip.src, ip.dst",
        "--limit",
        "5",
    ]);
    assert!(
        out.status.success(),
        "list with filter/fields failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!String::from_utf8_lossy(&out.stdout).trim().is_empty());

    let _ = std::fs::remove_file(&path);
}
