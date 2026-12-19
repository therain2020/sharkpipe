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
    let path = std::env::temp_dir().join(format!(
        "sharkpipe-cli-test-{}.pcapng",
        unique_suffix()
    ));
    std::fs::write(&path, &bytes).expect("write temp pcapng");
    path
}

/// Process-unique temp-name suffix (pid + monotonic nanos + per-process
/// counter). The counter is needed because two test threads can call
/// `SystemTime::now()` in the same clock tick on Windows and would otherwise
/// collide on the same temp file.
fn unique_suffix() -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{}-{}-{}", std::process::id(), nanos, n)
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
    // `open(...) | summary()` is a 2-statement script: both outputs are kept.
    let outputs = data["outputs"]
        .as_array()
        .unwrap_or_else(|| panic!("multi-statement JSON should have 'outputs', got: {}", stdout));
    assert_eq!(outputs.len(), 2);
    assert_eq!(outputs[0]["command"], "open");
    assert_eq!(outputs[1]["command"], "summary");
    assert_eq!(outputs[1]["data"]["frames"], 3);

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

#[test]
fn eval_rejects_expr_and_stdin_together() {
    let out = run(&["eval", "-e", "summary()", "--stdin"]);
    assert_eq!(out.status.code(), Some(1), "must exit non-zero");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("use either -e or --stdin, not both"),
        "stderr: {}",
        stderr
    );
}

#[test]
fn eval_multi_statement_prints_all_outputs() {
    let path = write_tiny_capture();
    let path_str = path.to_string_lossy().to_string();
    let script = format!(
        "open(\"{}\")\nsummary()\nendpoints()",
        escape_script_string(&path_str)
    );

    let out = run(&["eval", "-e", &script]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "multi eval failed: {}", stderr);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let open_pos = stdout.find("opened ").expect("open output missing");
    let summary_pos = stdout.find("summary: ").expect("summary output missing");
    let endpoints_pos = stdout.find("pkts").expect("endpoints output missing");
    assert!(
        open_pos < summary_pos && summary_pos < endpoints_pos,
        "outputs must appear in order:\n{}",
        stdout
    );

    let out = run(&["eval", "-e", &script, "--json"]);
    assert!(out.status.success());
    let data: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let outputs = data["outputs"].as_array().expect("outputs array");
    assert_eq!(outputs.len(), 3);
    assert_eq!(outputs[0]["command"], "open");
    assert_eq!(outputs[1]["command"], "summary");
    assert_eq!(outputs[2]["command"], "endpoints");

    // Single-statement --json output is unchanged (plain data object).
    let single = format!("open(\"{}\")", escape_script_string(&path_str));
    let out = run(&["eval", "-e", &single, "--json"]);
    assert!(out.status.success());
    let data: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(data["frames"], 3);
    assert!(data.get("outputs").is_none());

    let _ = std::fs::remove_file(&path);
}

#[test]
fn key_flag_is_parsed_and_threaded_into_open() {
    let path = write_tiny_capture();
    let path_str = path.to_string_lossy().to_string();
    let pem_path =
        std::env::temp_dir().join(format!("sharkpipe-cli-test-key-{}.pem", unique_suffix()));
    std::fs::write(
        &pem_path,
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcN\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();
    let pem_str = pem_path.to_string_lossy().to_string();

    // Accepted for summary / eval / tshark.
    let out = run(&["--key", &pem_str, "summary", &path_str]);
    assert!(
        out.status.success(),
        "--key summary failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("3 frames"));

    let out = run(&[
        "--key",
        &pem_str,
        "eval",
        "-e",
        &format!("open(\"{}\") | summary()", escape_script_string(&path_str)),
    ]);
    assert!(
        out.status.success(),
        "--key eval failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run(&["--key", &pem_str, "tshark", "-r", &path_str]);
    assert!(
        out.status.success(),
        "--key tshark failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Missing key file fails cleanly, proving the flag reaches open().
    let out = run(&["--key", "no-such-key.pem", "summary", &path_str]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no-such-key.pem"), "stderr: {}", stderr);

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&pem_path);
}

#[test]
fn summary_text_lists_findings() {
    let path = write_tiny_capture();
    let path_str = path.to_string_lossy().to_string();
    let out = run(&["summary", &path_str]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "summary failed: {}", stderr);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(stdout.contains("findings:"), "stdout: {}", stdout);
    assert!(stdout.contains("[info] http_cleartext"), "stdout: {}", stdout);
    assert!(stdout.contains("(frames 3)"), "stdout: {}", stdout);
    assert!(stdout.lines().count() <= 6, "stdout too long: {}", stdout);

    // --json stays the structured summary object.
    let out = run(&["summary", &path_str, "--json"]);
    let data: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(data["frames"], 3);
    assert_eq!(data["findings_count"], 1);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn clap_suggests_similar_subcommand() {
    let out = run(&["summray"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("'summary'"),
        "expected subcommand suggestion, got: {}",
        stderr
    );
}

#[test]
fn inspect_fields_without_colon_and_recipes_topic() {
    let out = run(&["inspect", "fields"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("fields:<proto>"), "stderr: {}", stderr);
    assert!(
        stderr.contains("tcp"),
        "stderr should mention protocols: {}",
        stderr
    );

    let out = run(&["inspect", "recipes"]);
    assert!(
        out.status.success(),
        "inspect recipes failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("1."), "stdout: {}", stdout);

    let out = run(&["inspect", "receipes"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("did you mean recipes?"),
        "stderr: {}",
        stderr
    );
}

#[test]
fn mcp_print_config_emits_ready_json() {
    let out = run(&["mcp", "--print-config"]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "mcp --print-config failed: {}", stderr);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let cfg: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    let server = &cfg["mcpServers"]["sharkpipe"];
    assert_eq!(server["args"], serde_json::json!(["mcp"]));
    let command = server["command"].as_str().expect("command string");
    assert!(
        !command.starts_with(r"\\?\"),
        "command must not use the verbatim prefix: {}",
        command
    );
    let p = std::path::Path::new(command);
    assert!(
        p.is_absolute(),
        "command must be an absolute path: {}",
        command
    );
    assert!(
        p.exists(),
        "command must point at the executable: {}",
        command
    );

    let help = run(&["mcp", "--help"]);
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("--print-config"), "help: {}", help_text);
}
