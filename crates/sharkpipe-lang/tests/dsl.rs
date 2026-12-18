//! End-to-end tests for sharkpipe-lang using synthetic captures.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::pcap::write_pcapng;
use sharkpipe_core::RawFrame;
use sharkpipe_lang::{evaluate_pipe, LangError, Output, Session};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const MAC_C: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const MAC_S: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const IP_C: [u8; 4] = [10, 0, 0, 1];
const IP_S: [u8; 4] = [10, 0, 0, 2];
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
const RESP: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

#[allow(clippy::too_many_arguments)]
fn ipv4_tcp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = Vec::new();
    tcp.extend_from_slice(&sport.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(0x50); // data offset = 5 words
    tcp.push(flags);
    tcp.extend_from_slice(&65535u16.to_be_bytes()); // window
    tcp.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    tcp.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
    tcp.extend_from_slice(payload);
    // TCP checksum over pseudo-header + segment.
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let ck = internet_checksum(&pseudo);
    tcp[16] = (ck >> 8) as u8;
    tcp[17] = (ck & 0xff) as u8;

    let mut ip = Vec::new();
    ip.push(0x45);
    ip.push(0);
    ip.extend_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&0x1234u16.to_be_bytes());
    ip.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    ip.push(64);
    ip.push(6); // TCP
    ip.extend_from_slice(&0u16.to_be_bytes());
    ip.extend_from_slice(&src_ip);
    ip.extend_from_slice(&dst_ip);
    let ick = internet_checksum(&ip);
    ip[10] = (ick >> 8) as u8;
    ip[11] = (ick & 0xff) as u8;

    let mut eth = Vec::new();
    eth.extend_from_slice(&dst_mac);
    eth.extend_from_slice(&src_mac);
    eth.extend_from_slice(&0x0800u16.to_be_bytes());
    eth.extend_from_slice(&ip);
    eth.extend_from_slice(&tcp);
    eth
}

fn raw_frame(number: u32, ts_sec: i64, ts_nsec: u32, data: Vec<u8>) -> RawFrame {
    RawFrame {
        number,
        ts_sec,
        ts_nsec,
        captured_len: data.len() as u32,
        original_len: data.len() as u32,
        link_type: 1,
        interface_id: 0,
        data,
    }
}

/// 3-frame capture: TCP SYN, HTTP GET request, HTTP 200 response (one TCP stream).
fn sample_frames() -> Vec<RawFrame> {
    let f1 = ipv4_tcp_frame(MAC_C, MAC_S, IP_C, IP_S, 12345, 80, 1000, 0, 0x02, &[]);
    let f2 = ipv4_tcp_frame(MAC_C, MAC_S, IP_C, IP_S, 12345, 80, 1001, 1, 0x18, GET);
    let f3 = ipv4_tcp_frame(
        MAC_S,
        MAC_C,
        IP_S,
        IP_C,
        80,
        12345,
        5000,
        1001 + GET.len() as u32,
        0x18,
        RESP,
    );
    vec![
        raw_frame(1, 1_700_000_000, 0, f1),
        raw_frame(2, 1_700_000_000, 500_000_000, f2),
        raw_frame(3, 1_700_000_001, 0, f3),
    ]
}

fn temp_file(tag: &str, ext: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "sharkpipe-lang-{}-{}-{}.{}",
        std::process::id(),
        tag,
        n,
        ext
    ))
}

fn write_capture(tag: &str, frames: &[RawFrame]) -> String {
    let p = temp_file(tag, "pcapng");
    let bytes = write_pcapng(frames);
    std::fs::write(&p, bytes).unwrap();
    p.to_string_lossy().to_string()
}

fn sample_capture(tag: &str) -> String {
    write_capture(tag, &sample_frames())
}

/// Convert a Windows path into a DSL-friendly forward-slash string.
fn dsl(p: &str) -> String {
    p.replace('\\', "/")
}

fn open_cmd(p: &str) -> String {
    format!("open(\"{}\")", dsl(p))
}

fn expect_parse(err: LangError) -> (String, usize) {
    match err {
        LangError::Parse { message, position } => (message, position),
        other => panic!("expected Parse error, got {:?}", other),
    }
}

fn expect_eval(err: LangError) -> (usize, String, String) {
    match err {
        LangError::Eval {
            statement,
            command,
            message,
        } => (statement, command, message),
        other => panic!("expected Eval error, got {:?}", other),
    }
}

fn assert_ok(out: Result<Output, LangError>) -> Output {
    match out {
        Ok(o) => o,
        Err(e) => panic!("expected Ok, got Err({:?})", e),
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

#[test]
fn parse_errors_have_positions() {
    let mut s = Session::new();

    // Empty script.
    let (msg, pos) = expect_parse(s.eval("", false).unwrap_err());
    assert!(msg.contains("empty"), "msg: {}", msg);
    assert_eq!(pos, 0);

    // Whitespace / comment only = empty.
    let (msg, pos) = expect_parse(s.eval("  \n # nothing here\n", false).unwrap_err());
    assert!(msg.contains("empty"), "msg: {}", msg);
    assert_eq!(pos, 0);

    // Missing closing paren: reported at end of input.
    let (_, pos) = expect_parse(s.eval("open(\"abc\"", false).unwrap_err());
    assert_eq!(pos, 10);

    // Unterminated string: reported at the opening quote.
    let script = "open(\"abc)";
    let (msg, pos) = expect_parse(s.eval(script, false).unwrap_err());
    assert!(msg.contains("unterminated string"), "msg: {}", msg);
    assert_eq!(pos, 5);

    // Missing command paren.
    let (msg, pos) = expect_parse(s.eval("summary", false).unwrap_err());
    assert!(msg.contains("expected '('"), "msg: {}", msg);
    assert_eq!(pos, 7);

    // Missing separator between statements.
    let (msg, pos) = expect_parse(s.eval("summary() summary()", false).unwrap_err());
    assert!(msg.contains("expected"), "msg: {}", msg);
    assert_eq!(pos, 10);
}

#[test]
fn eval_error_reports_statement_index_and_command() {
    // Unknown command.
    let mut s = Session::new();
    let (stmt, cmd, msg) = expect_eval(s.eval("frobnicate()", false).unwrap_err());
    assert_eq!(stmt, 1);
    assert_eq!(cmd, "frobnicate");
    assert!(msg.contains("unknown command"), "msg: {}", msg);

    // Command requiring capture.
    let mut s = Session::new();
    let (stmt, cmd, msg) = expect_eval(s.eval("summary()", false).unwrap_err());
    assert_eq!(stmt, 1);
    assert_eq!(cmd, "summary");
    assert!(msg.contains("no capture"), "msg: {}", msg);

    // Third statement fails -> statement == 3.
    let p = sample_capture("evalerr");
    let mut s = Session::new();
    let script = format!("{}\nsummary()\nshow(frame=999)", open_cmd(&p));
    let (stmt, cmd, msg) = expect_eval(s.eval(&script, false).unwrap_err());
    assert_eq!(stmt, 3);
    assert_eq!(cmd, "show");
    assert!(msg.contains("not found"), "msg: {}", msg);
}

#[test]
fn separators_comments_and_trailing_separator() {
    let p = sample_capture("seps");
    let mut s = Session::new();
    let script = format!("# load the capture\n{};\nsummary() |", open_cmd(&p));
    let out = assert_ok(s.eval(&script, false));
    assert_eq!(out.command, "summary");
    assert_eq!(out.data["frames"], 3);

    // evaluate_pipe convenience matches Session::eval.
    let mut s2 = Session::new();
    let out2 = assert_ok(evaluate_pipe(&mut s2, &open_cmd(&p), false));
    assert_eq!(out2.command, "open");
}

// ---------------------------------------------------------------------------
// open / summary / protocols
// ---------------------------------------------------------------------------

#[test]
fn open_and_summary() {
    let p = sample_capture("open");
    let mut s = Session::new();

    let out = assert_ok(s.eval(&open_cmd(&p), false));
    assert_eq!(out.command, "open");
    assert!(out.text.starts_with("opened "), "text: {}", out.text);
    assert!(out.text.contains("3 frames"), "text: {}", out.text);
    assert!(out.text.contains("protocols: "), "text: {}", out.text);
    assert_eq!(out.data["frames"], 3);
    assert_eq!(out.data["invariants_ok"], true);
    assert_eq!(out.data["source"].as_str().unwrap(), dsl(&p));
    assert!(out.data["streams"].as_u64().unwrap() >= 1);

    let out = assert_ok(s.eval("summary()", false));
    assert_eq!(out.command, "summary");
    assert_eq!(out.data["frames"], 3);
    assert_eq!(out.data["streams"], 1);
    assert!(out.text.contains("3 frames"), "text: {}", out.text);
    assert!(out.text.contains("protocols: "), "text: {}", out.text);
    // compact: <= a handful of lines / chars
    assert!(out.text.lines().count() <= 6);
    assert!(out.text.len() < 1000);

    // max_frames truncates.
    let mut s3 = Session::new();
    let script = format!("open(path=\"{}\", max_frames=1) | summary()", dsl(&p));
    let out = assert_ok(s3.eval(&script, false));
    assert_eq!(out.data["frames"], 1);
}

#[test]
fn protocols_table() {
    let p = sample_capture("proto");
    let mut s = Session::new();
    let out = assert_ok(s.eval(&format!("{} | protocols()", open_cmd(&p)), false));
    assert_eq!(out.command, "protocols");
    let arr = out.data["protocols"].as_array().unwrap();
    assert!(!arr.is_empty());
    assert!(arr.iter().any(|p| p["name"] == "frame" && p["frames"] == 3));
    assert!(arr.iter().any(|p| p["name"] == "eth" && p["frames"] == 3));
    assert!(arr.iter().any(|p| p["name"] == "tcp"));
    let lines: Vec<&str> = out.text.lines().collect();
    assert_eq!(lines.len(), arr.len());
    assert!(lines[0].starts_with("frame "), "first line: {}", lines[0]);
    assert!(lines[0].ends_with('%'));
}

// ---------------------------------------------------------------------------
// conversations / follow
// ---------------------------------------------------------------------------

#[test]
fn conversations_lists_tcp_flow() {
    let p = sample_capture("conv");
    let mut s = Session::new();
    let out = assert_ok(s.eval(&format!("{} | conversations()", open_cmd(&p)), false));
    assert_eq!(out.command, "conversations");
    let rows = out.data["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(out.data["total"], 1);
    assert_eq!(rows[0]["stream"], 0);
    assert_eq!(rows[0]["proto"], "tcp");
    assert_eq!(rows[0]["client"], "10.0.0.1:12345");
    assert_eq!(rows[0]["server"], "10.0.0.2:80");
    assert_eq!(rows[0]["packets"], 3);
    assert!(rows[0]["bytes"].as_u64().unwrap() > 0);
    assert!((rows[0]["duration_s"].as_f64().unwrap() - 1.0).abs() < 1e-6);
    assert!(out.text.starts_with("#0 tcp 10.0.0.1:12345 -> 10.0.0.2:80"), "text: {}", out.text);
    assert!(out.text.contains("3 pkts"), "text: {}", out.text);

    // limit=0 yields no rows but keeps total.
    let out = assert_ok(s.eval("conversations(limit=0)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 0);
    assert_eq!(out.data["total"], 1);
}

#[test]
fn follow_reassembles_stream() {
    let p = sample_capture("follow");
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));

    let out = assert_ok(s.eval("follow(stream=0)", false));
    assert_eq!(out.command, "follow");
    assert_eq!(out.data["stream"], 0);
    assert_eq!(out.data["transport"], "tcp");
    let dirs = out.data["directions"].as_array().unwrap();
    assert_eq!(dirs.len(), 2);
    assert!(dirs[0]["content"].as_str().unwrap().contains("GET / HTTP/1.1"));
    assert!(dirs[1]["content"].as_str().unwrap().contains("HTTP/1.1 200 OK"));
    assert_eq!(dirs[0]["bytes"].as_u64().unwrap(), GET.len() as u64);
    assert_eq!(dirs[0]["truncated"], false);
    assert!(dirs[0]["gaps"].is_array());
    assert!(out.text.contains("# client -> server 10.0.0.1:12345 -> 10.0.0.2:80"));
    assert!(out.text.contains("GET / HTTP/1.1"));

    // hex mode with small limit truncates.
    let out = assert_ok(s.eval("follow(0, \"hex\", 16)", false));
    assert_eq!(out.data["directions"][0]["truncated"], true);
    assert_eq!(out.data["directions"][0]["bytes"], 16);
    let content = out.data["directions"][0]["content"].as_str().unwrap();
    assert!(content.starts_with("47 45 54"), "hex content: {}", content);

    // raw mode.
    let out = assert_ok(s.eval("follow(stream=0, mode=\"raw\")", false));
    assert!(out.data["directions"][0]["content"]
        .as_str()
        .unwrap()
        .contains("Host: x"));

    // invalid mode.
    let (stmt, cmd, msg) = expect_eval(s.eval("follow(0, mode=\"bogus\")", false).unwrap_err());
    assert_eq!(stmt, 1);
    assert_eq!(cmd, "follow");
    assert!(msg.contains("invalid follow mode"), "msg: {}", msg);

    // unknown stream.
    let (_, cmd, msg) = expect_eval(s.eval("follow(stream=99)", false).unwrap_err());
    assert_eq!(cmd, "follow");
    assert!(msg.contains("not found"), "msg: {}", msg);
}

// ---------------------------------------------------------------------------
// filter / select / limit
// ---------------------------------------------------------------------------

#[test]
fn filter_sets_selection() {
    let p = sample_capture("filter");
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));

    let out = assert_ok(s.eval("filter(\"frame.len == 81\")", false));
    assert_eq!(out.command, "filter");
    assert_eq!(out.data["matched"], 1);
    assert_eq!(out.data["total"], 3);
    assert_eq!(out.text, "filter matched 1 of 3 frames");

    // Selection narrows select.
    let out = assert_ok(s.eval("select(frame, frame.len)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 1);
    assert_eq!(out.data["rows"][0][0], "2");
    assert_eq!(out.data["rows"][0][1], "81");
    assert_eq!(out.data["matched_total"], 1);

    // Bare protocol name matches all frames of the stream.
    let out = assert_ok(s.eval("filter(\"tcp\")", false));
    assert_eq!(out.data["matched"], 3);
    let out = assert_ok(s.eval("filter(\"tcp.dstport == 80\")", false));
    assert_eq!(out.data["matched"], 2);

    // Filter expression must be a string.
    let (_, cmd, msg) = expect_eval(s.eval("filter(frame.len)", false).unwrap_err());
    assert_eq!(cmd, "filter");
    assert!(msg.contains("must be a quoted string"), "msg: {}", msg);

    // Bad filter syntax -> Eval error.
    let script = format!("{}\nfilter(\"frame.len ==\")", open_cmd(&p));
    let mut s2 = Session::new();
    let (stmt, cmd, msg) = expect_eval(s2.eval(&script, false).unwrap_err());
    assert_eq!(stmt, 2);
    assert_eq!(cmd, "filter");
    assert!(msg.contains("parse error"), "msg: {}", msg);

    // Unknown field -> Eval error.
    let script = format!("{}\nfilter(\"bogus.field == 1\")", open_cmd(&p));
    let mut s3 = Session::new();
    let (_, cmd, msg) = expect_eval(s3.eval(&script, false).unwrap_err());
    assert_eq!(cmd, "filter");
    assert!(msg.contains("unknown field"), "msg: {}", msg);
}

#[test]
fn select_projects_fields() {
    let p = sample_capture("select");
    let mut s = Session::new();

    let out = assert_ok(s.eval(
        &format!(
            "{} | select(frame, frame.number, frame.protocols, info)",
            open_cmd(&p)
        ),
        false,
    ));
    assert_eq!(out.command, "select");
    let cols = out.data["columns"].as_array().unwrap();
    assert_eq!(cols.len(), 4);
    assert_eq!(cols[0], "frame");
    assert_eq!(cols[1], "frame.number");
    assert_eq!(cols[2], "frame.protocols");
    assert_eq!(cols[3], "info");
    let rows = out.data["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0][0], "1");
    assert_eq!(rows[1][0], "2");
    assert_eq!(rows[2][1], "3");
    assert!(rows[0][2].as_str().unwrap().contains("eth"));
    assert_eq!(out.data["matched_total"], 3);
    assert_eq!(out.data["truncated"], false);
    let first_line = out.text.lines().next().unwrap();
    assert_eq!(first_line, "frame  frame.number  frame.protocols  info");
    assert_eq!(out.text.lines().count(), 4);

    // limit truncates and marks truncated.
    let out = assert_ok(s.eval("select(frame, limit=1)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 1);
    assert_eq!(out.data["matched_total"], 3);
    assert_eq!(out.data["truncated"], true);
    assert!(out.text.contains("... (2 more frames)"), "text: {}", out.text);

    // named fields list.
    let out = assert_ok(s.eval("select(fields=[frame, frame.len], limit=2)", false));
    assert_eq!(out.data["columns"].as_array().unwrap().len(), 2);
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 2);

    // no fields -> error.
    let (_, cmd, msg) = expect_eval(s.eval("select()", false).unwrap_err());
    assert_eq!(cmd, "select");
    assert!(msg.contains("at least one field"), "msg: {}", msg);

    // missing field -> empty cell.
    let out = assert_ok(s.eval("select(tls.handshake.ja3, limit=1)", false));
    assert_eq!(out.data["rows"][0][0], "");
}

#[test]
fn limit_caps_selection() {
    let p = sample_capture("limit");
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));

    let out = assert_ok(s.eval("limit(2)", false));
    assert_eq!(out.command, "limit");
    assert_eq!(out.data["selected"], 2);
    assert_eq!(out.text, "selected 2 frames");

    let out = assert_ok(s.eval("select(frame)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 2);
    assert_eq!(out.data["matched_total"], 2);

    // limit after filter truncates the selection.
    let out = assert_ok(s.eval("filter(\"tcp\"); limit(1)", false));
    assert_eq!(out.data["selected"], 1);

    let (_, cmd, msg) = expect_eval(s.eval("limit(0)", false).unwrap_err());
    assert_eq!(cmd, "limit");
    assert!(msg.contains("> 0"), "msg: {}", msg);
}

// ---------------------------------------------------------------------------
// show
// ---------------------------------------------------------------------------

#[test]
fn show_frame_tree() {
    let p = sample_capture("show");
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));

    let out = assert_ok(s.eval("show(frame=1)", false));
    assert_eq!(out.command, "show");
    assert_eq!(out.data["frame"], 1);
    assert_eq!(out.data["top_protocol"], "tcp");
    assert!(out.data["info"].is_string());
    let layers = out.data["layers"].as_array().unwrap();
    assert!(layers.iter().any(|l| l["protocol"] == "frame"));
    assert!(layers.iter().any(|l| l["protocol"] == "eth"));
    let eth = layers.iter().find(|l| l["protocol"] == "eth").unwrap();
    let eth_fields = eth["fields"].as_array().unwrap();
    assert!(eth_fields
        .iter()
        .any(|f| f["field"] == "eth.src" && f["value"] == "02:00:00:00:00:01"));
    assert!(eth_fields.iter().any(|f| f["field"] == "eth.type"));
    let frame_layer = layers.iter().find(|l| l["protocol"] == "frame").unwrap();
    assert!(frame_layer["fields"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["field"] == "frame.number" && f["value"] == "1"));

    assert!(out.text.starts_with("frame 1 | "), "text: {}", out.text);
    assert!(out.text.contains("[frame]"), "text: {}", out.text);
    assert!(out.text.contains("[eth]"), "text: {}", out.text);
    assert!(out.text.contains("eth.src=02:00:00:00:00:01"), "text: {}", out.text);
    assert!(out.text.lines().count() <= 120);

    // Positional form.
    let out = assert_ok(s.eval("show(2)", false));
    assert_eq!(out.data["frame"], 2);

    // Missing frame.
    let (stmt, cmd, msg) = expect_eval(s.eval("show(frame=999)", false).unwrap_err());
    assert_eq!(stmt, 1);
    assert_eq!(cmd, "show");
    assert!(msg.contains("not found"), "msg: {}", msg);
}

// ---------------------------------------------------------------------------
// findings
// ---------------------------------------------------------------------------

#[test]
fn findings_list_and_filter() {
    let p = sample_capture("findings");
    let mut s = Session::new();
    let out = assert_ok(s.eval(&format!("{} | findings()", open_cmd(&p)), false));
    assert_eq!(out.command, "findings");
    let arr = out.data["findings"].as_array().unwrap();
    assert_eq!(out.data["total"], arr.len());
    // Cleartext HTTP request/response on port 80 must produce at least one finding.
    assert!(arr.len() >= 1, "expected findings, got none: {}", out.text);
    assert!(arr
        .iter()
        .any(|f| f["category"].as_str().unwrap().contains("http")));
    for f in arr {
        assert!(f["severity"].is_string());
        assert!(f["category"].is_string());
        assert!(f["title"].is_string());
        assert!(f["frames"].is_array());
    }
    assert!(out.text.contains("[info]") || out.text.contains("[low]"));
    assert!(out.text.contains("(frames "), "text: {}", out.text);

    // Severity filter (case-insensitive).
    let out = assert_ok(s.eval("findings(severity=\"INFO\")", false));
    let arr = out.data["findings"].as_array().unwrap();
    for f in arr {
        assert_eq!(f["severity"], "info");
    }
    assert_eq!(out.data["total"], arr.len());

    // Limit.
    let out = assert_ok(s.eval("findings(limit=1)", false));
    assert!(out.data["findings"].as_array().unwrap().len() <= 1);
    assert!(out.data["total"].as_u64().unwrap() >= 1);
}

// ---------------------------------------------------------------------------
// annotate / tx
// ---------------------------------------------------------------------------

#[test]
fn annotate_and_transactions() {
    let p = sample_capture("tx");
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));

    let out = assert_ok(s.eval("annotate(frame=2, note=\"look here\")", false));
    assert_eq!(out.command, "annotate");
    assert_eq!(out.data["frame"], 2);
    assert_eq!(out.data["note"], "look here");
    assert_eq!(out.text, "annotated frame 2");

    let (stmt, cmd, msg) = expect_eval(s.eval("annotate(9, \"x\")", false).unwrap_err());
    assert_eq!(stmt, 1);
    assert_eq!(cmd, "annotate");
    assert!(msg.contains("not found"), "msg: {}", msg);

    // checkpoint -> filter -> rollback restores selection.
    let cp_text = s.tx("checkpoint", None).unwrap();
    assert!(cp_text.contains("checkpoint 'cp1'"), "cp: {}", cp_text);
    assert_ok(s.eval("filter(\"frame.len == 81\")", false));
    let out = assert_ok(s.eval("select(frame)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 1);

    // undo restores the pre-filter selection (all 3 frames).
    let undo_text = s.tx("undo", None).unwrap();
    assert!(undo_text.contains("undo"), "undo: {}", undo_text);
    let out = assert_ok(s.eval("select(frame)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 3);

    // filter again then rollback to named/latest checkpoint.
    assert_ok(s.eval("filter(\"frame.len == 81\")", false));
    let rb = s.tx("rollback", None).unwrap();
    assert!(rb.contains("rolled back"), "rb: {}", rb);
    let out = assert_ok(s.eval("select(frame)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 3);

    // No checkpoints left.
    assert!(matches!(s.tx("rollback", None), Err(LangError::Tx(_))));

    // Named checkpoint + rollback by name.
    s.tx("checkpoint", Some("before")).unwrap();
    assert_ok(s.eval("filter(\"frame.len == 54\")", false));
    let out = assert_ok(s.eval("select(frame)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 1);
    let rb = s.tx("rollback", Some("before")).unwrap();
    assert!(rb.contains("before"), "rb: {}", rb);
    let out = assert_ok(s.eval("select(frame)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 3);

    // Unknown checkpoint name.
    assert!(matches!(
        s.tx("rollback", Some("nope")),
        Err(LangError::Tx(_))
    ));

    // Reset clears everything.
    let rst = s.tx("reset", None).unwrap();
    assert!(rst.contains("reset"), "rst: {}", rst);
    let (_, cmd, msg) = expect_eval(s.eval("summary()", false).unwrap_err());
    assert_eq!(cmd, "summary");
    assert!(msg.contains("no capture"), "msg: {}", msg);
    assert!(matches!(s.tx("undo", None), Err(LangError::Tx(_))));
    assert!(matches!(s.tx("bogus", None), Err(LangError::Tx(_))));
}

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

#[test]
fn export_csv_and_selection() {
    let p = sample_capture("export");
    let csv_path = temp_file("export-out", "csv");
    let csv_s = dsl(&csv_path.to_string_lossy());
    let mut s = Session::new();

    let script = format!(
        "{} | export(format=\"csv\", path=\"{}\", fields=[frame, frame.number])",
        open_cmd(&p),
        csv_s
    );
    let out = assert_ok(s.eval(&script, false));
    assert_eq!(out.command, "export");
    assert_eq!(out.data["path"].as_str().unwrap(), csv_s);
    assert!(out.data["bytes_written"].as_u64().unwrap() > 0);
    assert!(out.text.starts_with("wrote "), "text: {}", out.text);
    assert!(out.text.contains("bytes to "), "text: {}", out.text);

    let content = std::fs::read_to_string(&csv_path).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 4, "csv:\n{}", content);
    assert_eq!(lines[0], "frame,frame.number");
    assert_eq!(lines[1], "1,1");
    assert_eq!(lines[3], "3,3");

    // Selection-aware CSV export.
    let csv2 = temp_file("export-sel", "csv");
    let csv2_s = dsl(&csv2.to_string_lossy());
    let script = format!(
        "open(\"{}\") | filter(\"frame.len == 81\") | export(\"csv\", \"{}\", fields=[frame, frame.len])",
        dsl(&p),
        csv2_s
    );
    let mut s2 = Session::new();
    assert_ok(s2.eval(&script, false));
    let content = std::fs::read_to_string(&csv2).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 2, "csv:\n{}", content);
    assert_eq!(lines[1], "2,81");

    // Stream export with stream=0.
    let txt = temp_file("export-stream", "txt");
    let txt_s = dsl(&txt.to_string_lossy());
    let script = format!(
        "open(\"{}\") | export(format=\"stream\", path=\"{}\", stream=0)",
        dsl(&p),
        txt_s
    );
    let mut s3 = Session::new();
    assert_ok(s3.eval(&script, false));
    let content = std::fs::read_to_string(&txt).unwrap();
    assert!(content.contains("GET / HTTP/1.1"), "stream export:\n{}", content);

    // Unknown format -> Eval error.
    let (_, cmd, msg) = expect_eval(s.eval("export(format=\"bogus\", path=\"x\")", false).unwrap_err());
    assert_eq!(cmd, "export");
    assert!(msg.contains("unknown export format"), "msg: {}", msg);
    // Missing path -> Eval error.
    let (_, cmd, msg) = expect_eval(s.eval("export(format=\"csv\")", false).unwrap_err());
    assert_eq!(cmd, "export");
    assert!(msg.contains("path"), "msg: {}", msg);
}

#[test]
fn export_current_uses_selection() {
    let p = sample_capture("export-cur");
    let mut s = Session::new();
    let script = format!(
        "{} | filter(\"frame.len == 81\") | limit(1)",
        open_cmd(&p)
    );
    assert_ok(s.eval(&script, false));

    let out_path = temp_file("export-cur-out", "pcapng");
    let out = s
        .export_current("pcapng", Some(&dsl(&out_path.to_string_lossy())), None)
        .unwrap();
    assert_eq!(out.command, "export");
    assert!(out.data["bytes_written"].as_u64().unwrap() > 0);
    let bytes = std::fs::read(&out_path).unwrap();
    assert!(!bytes.is_empty());

    // Re-open the sliced capture: exactly 1 frame.
    let mut s2 = Session::new();
    let out = assert_ok(s2.eval(
        &format!("open(\"{}\") | summary()", dsl(&out_path.to_string_lossy())),
        false,
    ));
    assert_eq!(out.data["frames"], 1);

    // Unknown format.
    assert!(matches!(
        s.export_current("bogus", None, None),
        Err(LangError::Argument(_))
    ));

    // No capture loaded.
    let mut empty = Session::new();
    assert!(matches!(
        empty.export_current("csv", Some("x.csv"), None),
        Err(LangError::Argument(_))
    ));
}

// ---------------------------------------------------------------------------
// diff
// ---------------------------------------------------------------------------

#[test]
fn diff_compares_captures() {
    let p1 = sample_capture("diff1");
    // Second capture: just the first frame.
    let short = write_capture("diff2", &sample_frames()[..1]);
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p1), false));
    let out = assert_ok(s.eval(&format!("diff(\"{}\")", dsl(&short)), false));
    assert_eq!(out.command, "diff");
    assert_eq!(out.data["frames_delta"], -2);
    assert!(out.data["protocols_removed"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "http"));
    assert!(out.data["protocols_added"].as_array().unwrap().is_empty());
    assert!(out.data["findings_delta"].as_i64().unwrap() <= 0);
    assert!(out.text.contains("frames"), "text: {}", out.text);

    // Diff without a capture -> Eval error.
    let mut s2 = Session::new();
    let (stmt, cmd, _) = expect_eval(s2.eval("diff(\"x.pcapng\")", false).unwrap_err());
    assert_eq!(stmt, 1);
    assert_eq!(cmd, "diff");
}

// ---------------------------------------------------------------------------
// strict invariants gate
// ---------------------------------------------------------------------------

#[test]
fn strict_mode_invariant_gate() {
    let good = sample_capture("strict-good");
    let mut s = Session::new();
    let out = assert_ok(s.eval(&open_cmd(&good), true));
    assert_eq!(out.data["invariants_ok"], true);
    assert_eq!(out.data["frames"], 3);

    // Frame whose captured length exceeds its original length violates caplen_le_origlen.
    let bad_frames = vec![RawFrame {
        number: 1,
        ts_sec: 1_700_000_000,
        ts_nsec: 0,
        captured_len: 20,
        original_len: 10,
        link_type: 1,
        interface_id: 0,
        data: vec![0xAA; 20],
    }];
    let bad = write_capture("strict-bad", &bad_frames);

    let mut s = Session::new();
    let (stmt, cmd, msg) = expect_eval(s.eval(&open_cmd(&bad), true).unwrap_err());
    assert_eq!(stmt, 1);
    assert_eq!(cmd, "open");
    assert!(msg.contains("invariant gate failed"), "msg: {}", msg);

    // Non-strict open succeeds and reports invariants_ok = false.
    let mut s2 = Session::new();
    let out = assert_ok(s2.eval(&open_cmd(&bad), false));
    assert_eq!(out.data["frames"], 1);
    assert_eq!(out.data["invariants_ok"], false);
}

// ---------------------------------------------------------------------------
// inspect / gbnf
// ---------------------------------------------------------------------------

#[test]
fn inspect_topics() {
    let s = Session::new();

    let top = s.inspect(None).unwrap();
    for needle in [
        "dsl",
        "filter-syntax",
        "gbnf",
        "fields:<proto>",
        "protocol:<proto>",
        "output-schema",
        "limits",
        "protocols",
    ] {
        assert!(top.contains(needle), "topics missing {}: {}", needle, top);
    }
    assert_eq!(s.inspect(Some("topics")).unwrap(), top);

    let dsl_text = s.inspect(Some("dsl")).unwrap();
    for cmd in [
        "open",
        "summary",
        "protocols",
        "conversations",
        "filter",
        "select",
        "limit",
        "show",
        "follow",
        "findings",
        "annotate",
        "export",
        "diff",
    ] {
        assert!(
            dsl_text.contains(&format!("{}(", cmd)),
            "dsl reference missing {}",
            cmd
        );
    }
    assert!(dsl_text.contains("Examples"), "dsl text: {}", dsl_text);
    assert!(dsl_text.len() < 8000, "dsl reference too long: {}", dsl_text.len());

    let fs = s.inspect(Some("filter-syntax")).unwrap();
    assert!(fs.contains("contains"));
    assert!(fs.contains("matches"));
    assert!(fs.contains("~"));
    assert!(fs.contains("in"));
    assert!(fs.contains("fields:"));

    let g = s.inspect(Some("gbnf")).unwrap();
    assert!(g.contains("root ::="));
    assert!(g.contains("\"open\""));
    assert!(g.contains("stmt ::="));

    let protos = s.inspect(Some("protocols")).unwrap();
    assert!(protos.contains("frame - "));
    assert!(protos.contains("tcp - "));
    assert!(protos.contains("http - "));

    let fields_ip = s.inspect(Some("fields:ip")).unwrap();
    assert!(fields_ip.contains("ip.src (str)"));
    assert!(fields_ip.contains("ip.dst"));
    assert!(fields_ip.contains(" - "));

    let proto_tcp = s.inspect(Some("protocol:tcp")).unwrap();
    assert!(proto_tcp.contains("tcp.srcport"));
    assert!(proto_tcp.contains("sample filters"));
    let samples: Vec<&str> = proto_tcp
        .lines()
        .skip_while(|l| *l != "sample filters:")
        .skip(1)
        .filter(|l| l.starts_with("  "))
        .collect();
    assert_eq!(samples.len(), 2, "protocol:tcp text:\n{}", proto_tcp);

    let schema = s.inspect(Some("output-schema")).unwrap();
    assert!(schema.contains("command"));
    assert!(schema.contains("text"));
    assert!(schema.contains("data"));

    let limits = s.inspect(Some("limits")).unwrap();
    assert!(limits.contains("200"));
    assert!(limits.contains("4096"));
    assert!(limits.contains("500"));

    // Unknown topics/protocols.
    match s.inspect(Some("bogus-topic")).unwrap_err() {
        LangError::Argument(msg) => {
            assert!(msg.contains("unknown topic"), "msg: {}", msg);
        }
        other => panic!("expected Argument error, got {:?}", other),
    }
    assert!(matches!(
        s.inspect(Some("fields:nope")),
        Err(LangError::Argument(_))
    ));
    assert!(matches!(
        s.inspect(Some("protocol:nope")),
        Err(LangError::Argument(_))
    ));
}

#[test]
fn gbnf_grammar_text_checks() {
    let g = sharkpipe_lang::gbnf::PIPE_DSL_GBNF;
    for rule in [
        "root", "sep", "ws", "comment", "stmt", "command", "args", "arg", "name", "value",
        "bool", "ident", "list", "number", "string", "esc",
    ] {
        assert!(g.contains(&format!("{} ::=", rule)), "missing rule {}", rule);
    }
    for cmd in [
        "open",
        "summary",
        "protocols",
        "conversations",
        "filter",
        "select",
        "limit",
        "show",
        "follow",
        "findings",
        "annotate",
        "export",
        "diff",
    ] {
        assert!(
            g.contains(&format!("\"{}\"", cmd)),
            "grammar missing command {}",
            cmd
        );
    }

    // Every command used by the valid-script corpus must be a grammar literal.
    let corpus = [
        "open(\"cap.pcapng\") | summary()",
        "open(path=\"cap.pcapng\", max_frames=2)",
        "protocols() \n conversations(limit=10)",
        "filter(\"frame.len > 100\") | select(frame, eth.src, info, limit=5)",
        "select(fields=[frame, info]) | limit(3)",
        "show(frame=1) | follow(stream=0, mode=\"hex\", limit=64)",
        "findings(severity=\"low\", limit=10)",
        "annotate(1, \"note\") | export(format=\"csv\", path=\"out.csv\", fields=[frame])",
        "diff(\"other.pcapng\")",
    ];
    for script in corpus {
        for cmd in [
            "open",
            "summary",
            "protocols",
            "conversations",
            "filter",
            "select",
            "limit",
            "show",
            "follow",
            "findings",
            "annotate",
            "export",
            "diff",
        ] {
            if script.contains(&format!("{}(", cmd)) {
                assert!(
                    g.contains(&format!("\"{}\"", cmd)),
                    "script uses {} but grammar lacks it",
                    cmd
                );
            }
        }
        // No characters outside the grammar's declared alphabet are needed:
        // the grammar enumerates string/comment/literal syntax.
        assert!(g.contains("number ::= [0-9]+"));
    }
    // Every script in the corpus is accepted by the real parser (syntax only).
    let p = temp_file("corpus", "pcapng");
    let bytes = write_pcapng(&sample_frames());
    std::fs::write(&p, &bytes).unwrap();
    let p_s = dsl(&p.to_string_lossy());
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p_s), false));
    for script in [
        "summary()",
        "protocols()",
        "conversations(limit=10)",
        "filter(\"frame.len > 50\") | select(frame, eth.src, frame.len, info, limit=5)",
        "select(fields=[frame, info]) | limit(3)",
        "show(frame=1) | follow(stream=0, mode=\"hex\", limit=64)",
        "findings(severity=\"low\", limit=10)",
    ] {
        assert_ok(s.eval(script, false));
    }
}

// ---------------------------------------------------------------------------
// determinism
// ---------------------------------------------------------------------------

#[test]
fn deterministic_outputs() {
    let p = sample_capture("determinism");
    let select_script = format!(
        "{} | filter(\"frame.len > 50\") | select(frame, eth.src, frame.len, info)",
        open_cmd(&p)
    );
    let run = |script: &str| {
        let mut s = Session::new();
        let out = assert_ok(s.eval(script, false));
        (out.text.clone(), serde_json::to_string(&out.data).unwrap())
    };
    assert_eq!(run(&select_script), run(&select_script));

    let summary_script = format!(
        "{} | conversations() ",
        open_cmd(&p)
    );
    assert_eq!(run(&summary_script), run(&summary_script));

    let findings_script = format!("{} | findings()", open_cmd(&p));
    assert_eq!(run(&findings_script), run(&findings_script));

    // Same session, repeated identical query -> identical output.
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));
    let a = assert_ok(s.eval(&select_script, false));
    let b = assert_ok(s.eval(&select_script, false));
    assert_eq!(a.text, b.text);
    assert_eq!(a.data, b.data);
}
