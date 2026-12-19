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

/// Build an ethernet + IPv4 + TCP frame (10.0.0.1 -> 10.0.0.2).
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

/// Synthetic 3-frame TCP capture: SYN (40000->80), SYN/ACK (80->40000),
/// PSH/ACK with an HTTP GET (40000->80).
fn write_tiny_capture() -> PathBuf {
    let f1 = tcp_frame(40000, 80, 1000, 0, 0x02 /* SYN */, &[]);
    let f2 = tcp_frame(80, 40000, 2000, 1001, 0x12 /* SYN|ACK */, &[]);
    let f3 = tcp_frame(
        40000,
        80,
        1001,
        2001,
        0x18, /* PSH|ACK */
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
    );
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
    let path = std::env::temp_dir().join(format!(
        "sharkpipe-tshark-compat-test-{}.pcapng",
        unique_suffix()
    ));
    std::fs::write(&path, &bytes).expect("write temp pcapng");
    path
}

/// Process-unique temp-name suffix (pid + monotonic nanos + per-process
/// counter) so parallel test threads never collide on the same file.
fn unique_suffix() -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{}-{}-{}", std::process::id(), nanos, n)
}

fn stdout_lines(out: &std::process::Output) -> Vec<String> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect()
}

#[test]
fn tshark_fields_mode_outputs_tab_separated_columns() {
    let path = write_tiny_capture();
    let p = path.to_string_lossy().to_string();
    let out = run(&[
        "tshark",
        "-r",
        &p,
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "ip.src",
    ]);
    assert!(
        out.status.success(),
        "tshark -T fields failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_lines(&out),
        vec!["1\t10.0.0.1", "2\t10.0.0.1", "3\t10.0.0.1"]
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tshark_multi_value_and_unknown_field_columns() {
    let path = write_tiny_capture();
    let p = path.to_string_lossy().to_string();
    let out = run(&[
        "tshark",
        "-r",
        &p,
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "tcp.port",
        "-e",
        "no.such.field",
    ]);
    assert!(
        out.status.success(),
        "tshark failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // tcp.port is multi-valued: source,destination; unknown field -> empty column.
    assert_eq!(
        stdout_lines(&out),
        vec!["1\t40000,80\t", "2\t80,40000\t", "3\t40000,80\t"]
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tshark_fields_without_e_defaults_to_frame_number() {
    let path = write_tiny_capture();
    let p = path.to_string_lossy().to_string();
    let out = run(&["tshark", "-r", &p, "-T", "fields"]);
    assert!(
        out.status.success(),
        "tshark failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_lines(&out), vec!["1", "2", "3"]);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tshark_filter_selects_frames() {
    let path = write_tiny_capture();
    let p = path.to_string_lossy().to_string();

    // Filter on a frame field.
    let out = run(&[
        "tshark",
        "-r",
        &p,
        "-Y",
        "frame.number == 2",
        "-T",
        "fields",
        "-e",
        "frame.number",
    ]);
    assert!(
        out.status.success(),
        "tshark -Y failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_lines(&out), vec!["2"]);

    // Filter on tcp.dstport == 80 selects SYN and the HTTP data frame.
    let out = run(&[
        "tshark",
        "-r",
        &p,
        "-Y",
        "tcp.dstport == 80",
        "-T",
        "fields",
        "-e",
        "frame.number",
    ]);
    assert!(
        out.status.success(),
        "tshark -Y tcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_lines(&out), vec!["1", "3"]);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tshark_count_caps_frames() {
    let path = write_tiny_capture();
    let p = path.to_string_lossy().to_string();
    let out = run(&[
        "tshark",
        "-r",
        &p,
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-c",
        "1",
    ]);
    assert!(
        out.status.success(),
        "tshark -c failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_lines(&out), vec!["1"]);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tshark_default_mode_prints_frame_protocols_info() {
    let path = write_tiny_capture();
    let p = path.to_string_lossy().to_string();
    let out = run(&["tshark", "-r", &p, "-n"]);
    assert!(
        out.status.success(),
        "tshark default mode failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines = stdout_lines(&out);
    assert_eq!(lines.len(), 3);
    for (i, line) in lines.iter().enumerate() {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 3, "expected 3 tab columns, got: {:?}", line);
        assert_eq!(cols[0], (i + 1).to_string());
        assert!(
            cols[1].contains("eth") && cols[1].contains("ip") && cols[1].contains("tcp"),
            "frame.protocols column should list eth/ip/tcp, got: {}",
            cols[1]
        );
        assert!(!cols[2].is_empty(), "info column should be non-empty");
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tshark_invalid_filter_exits_1() {
    let path = write_tiny_capture();
    let p = path.to_string_lossy().to_string();
    let out = run(&["tshark", "-r", &p, "-Y", "not_a_real_field == 1"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
    assert!(stderr.contains("error"), "stderr: {}", stderr);
    assert!(
        stderr.contains("filter") || stderr.contains("unknown field"),
        "stderr should mention the filter: {}",
        stderr
    );

    // Malformed syntax also exits 1.
    let out = run(&["tshark", "-r", &p, "-Y", "tcp.port =="]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!out.stderr.is_empty());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tshark_nonexistent_file_exits_1() {
    let missing = std::env::temp_dir().join(format!(
        "sharkpipe-no-such-capture-{}.pcapng",
        unique_suffix()
    ));
    let m = missing.to_string_lossy().to_string();
    let out = run(&["tshark", "-r", &m, "-T", "fields", "-e", "frame.number"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.to_lowercase().contains("error"),
        "stderr should contain error, got: {}",
        stderr
    );
}

#[test]
fn tshark_unsupported_t_format_exits_1() {
    let path = write_tiny_capture();
    let p = path.to_string_lossy().to_string();
    let out = run(&["tshark", "-r", &p, "-T", "json"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("only") && stderr.contains("fields"),
        "stderr should explain only fields is supported, got: {}",
        stderr
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tshark_help_works() {
    let out = run(&["tshark", "--help"]);
    assert!(
        out.status.success(),
        "tshark --help failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("-r"), "help should list -r: {}", stdout);
    assert!(stdout.contains("-Y"), "help should list -Y: {}", stdout);
    assert!(stdout.contains("fields"), "help should mention fields: {}", stdout);
}
