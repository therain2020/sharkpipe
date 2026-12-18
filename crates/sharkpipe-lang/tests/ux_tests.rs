//! UX fixes: multi-statement output, select field errors, inspect hints/recipes,
//! summary findings, session default key, export_current_with options.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::pcap::write_pcapng;
use sharkpipe_core::RawFrame;
use sharkpipe_lang::{combine_outputs, LangError, Output, Session};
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
    tcp.push(0x50);
    tcp.push(flags);
    tcp.extend_from_slice(&65535u16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(payload);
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
    ip.extend_from_slice(&0x4000u16.to_be_bytes());
    ip.push(64);
    ip.push(6);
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

/// 3-frame capture: TCP SYN, HTTP GET request, HTTP 200 response.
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
        "sharkpipe-ux-{}-{}-{}.{}",
        std::process::id(),
        tag,
        n,
        ext
    ))
}

fn sample_capture(tag: &str) -> String {
    let p = temp_file(tag, "pcapng");
    let bytes = write_pcapng(&sample_frames());
    std::fs::write(&p, bytes).unwrap();
    p.to_string_lossy().replace('\\', "/")
}

fn open_cmd(p: &str) -> String {
    format!("open(\"{}\")", p)
}

fn assert_ok(out: Result<Output, LangError>) -> Output {
    match out {
        Ok(o) => o,
        Err(e) => panic!("expected Ok, got Err({:?})", e),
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

// ---------------------------------------------------------------------------
// Multi-statement scripts
// ---------------------------------------------------------------------------

#[test]
fn eval_all_returns_every_statement_output_in_order() {
    let p = sample_capture("multi");
    let mut s = Session::new();
    let script = format!(
        "{}\n{}\n{}\n{}\n{}",
        open_cmd(&p),
        "stats()",
        open_cmd(&p),
        "endpoints(limit=2)",
        "timeline(bucket=1.0)"
    );
    let outs = s.eval_all(&script, false).unwrap();
    assert_eq!(outs.len(), 5);
    let cmds: Vec<&str> = outs.iter().map(|o| o.command.as_str()).collect();
    assert_eq!(
        cmds,
        vec!["open", "stats", "open", "endpoints", "timeline"]
    );
    assert_eq!(outs[1].data["total"], 1);
    assert_eq!(outs[3].data["rows"].as_array().unwrap().len(), 2);
    assert_eq!(outs[4].data["total"], 2);
}

#[test]
fn readiness_example_all_commands_appear_in_order() {
    let p = sample_capture("readme");
    let mut s = Session::new();
    let script = format!(
        "{} | stats()\n{} | endpoints(limit = 20)\n{} | timeline(bucket = 1.0)",
        open_cmd(&p),
        open_cmd(&p),
        open_cmd(&p)
    );
    let outs = s.eval_all(&script, false).unwrap();
    assert_eq!(outs.len(), 6);
    let combined = combine_outputs(&outs);
    assert_eq!(combined.command, "multi");
    for needle in ["opened ", "#0 tcp", "pkts", "+0.000s"] {
        assert!(combined.text.contains(needle), "missing {}: {}", needle, combined.text);
    }
    let open_pos = combined.text.find("opened ").unwrap();
    let stats_pos = combined.text.find("retrans=").unwrap();
    let endpoints_pos = combined.text.find("tx=").unwrap();
    let timeline_pos = combined.text.find("+0.000s").unwrap();
    assert!(open_pos < stats_pos && stats_pos < endpoints_pos && endpoints_pos < timeline_pos);
    let outputs = combined.data["outputs"].as_array().unwrap();
    assert_eq!(outputs.len(), 6);
    assert_eq!(outputs[1]["command"], "stats");
    assert_eq!(outputs[3]["command"], "endpoints");
    assert_eq!(outputs[5]["command"], "timeline");

    // Single statement stays byte-identical when combined.
    let single = assert_ok(s.eval("summary()", false));
    let single_all = s.eval_all("summary()", false).unwrap();
    assert_eq!(single_all.len(), 1);
    let combined_single = combine_outputs(&single_all);
    assert_eq!(combined_single.command, single.command);
    assert_eq!(combined_single.text, single.text);
    assert_eq!(combined_single.data, single.data);
}

#[test]
fn multi_statement_preserves_selection_and_limit_semantics() {
    let p = sample_capture("multi-sel");
    let mut s = Session::new();
    let script = format!(
        "{} | filter(\"frame.len == 81\") | select(frame, info) | limit(1)",
        open_cmd(&p)
    );
    let outs = s.eval_all(&script, false).unwrap();
    assert_eq!(outs.len(), 4);
    assert_eq!(outs[1].command, "filter");
    assert_eq!(outs[1].data["matched"], 1);
    assert_eq!(outs[2].command, "select");
    assert_eq!(outs[2].data["rows"].as_array().unwrap().len(), 1);
    assert_eq!(outs[3].command, "select");
    assert_eq!(outs[3].data["rows"].as_array().unwrap().len(), 1);
    assert_eq!(outs[3].data["matched_total"], 1);

    // Session::eval still returns the last statement's output.
    let last = assert_ok(s.eval("select(frame)", false));
    assert_eq!(last.command, "select");
    assert_eq!(last.data["rows"].as_array().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// select() unknown field errors
// ---------------------------------------------------------------------------

#[test]
fn select_unknown_field_errors_with_suggestion() {
    let p = sample_capture("select-err");
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));

    let (_, cmd, msg) = expect_eval(s.eval("select(ip.sr)", false).unwrap_err());
    assert_eq!(cmd, "select");
    assert!(
        msg.contains("unknown field: ip.sr (did you mean ip.src?)"),
        "msg: {}",
        msg
    );

    let (_, cmd, msg) = expect_eval(s.eval("select(frame, bogus.proto.x)", false).unwrap_err());
    assert_eq!(cmd, "select");
    assert!(
        msg.contains("unknown protocol 'bogus'") && msg.contains("inspect(\"protocols\")"),
        "msg: {}",
        msg
    );

    let (_, cmd, msg) = expect_eval(s.eval("select(frame, tcp.portz)", false).unwrap_err());
    assert_eq!(cmd, "select");
    assert!(msg.contains("unknown field"), "msg: {}", msg);

    // Known catalog fields and pseudo-fields still work.
    assert_ok(s.eval("select(frame, info, ip.src, tcp.port, tls.handshake.ja3)", false));

    // filter() gets the same protocol-list hint for unknown protocol prefixes.
    let (_, cmd, msg) = expect_eval(s.eval("filter(\"bogus.proto.x == 1\")", false).unwrap_err());
    assert_eq!(cmd, "filter");
    assert!(
        msg.contains("unknown protocol 'bogus'") && msg.contains("inspect(\"protocols\")"),
        "msg: {}",
        msg
    );
    let (_, _, msg) = expect_eval(s.eval("filter(\"ip.nonexistent == 1\")", false).unwrap_err());
    assert_eq!(msg, "unknown field: ip.nonexistent", "msg: {}", msg);
}

// ---------------------------------------------------------------------------
// inspect topics: hints, recipes, corrected schema wording
// ---------------------------------------------------------------------------

#[test]
fn inspect_topics_list_and_hint() {
    let s = Session::new();
    let topics = s.inspect(None).unwrap();
    assert!(topics.contains("recipes"), "topics: {}", topics);

    let rec = s.inspect(Some("recipes")).unwrap();
    for n in 1..=10 {
        assert!(rec.contains(&format!("\n{}.", n)) || rec.starts_with(&format!("{}.", n)));
    }
    for term in [
        "dns.qry.name",
        "tls.handshake.ja3",
        "http.authorization",
        "stats(",
        "follow(",
        "keylog=",
        "timeline(",
        "define(",
        "diff(",
        "findings(",
        "evidence=true",
    ] {
        assert!(rec.contains(term), "recipes missing {term}: {rec}");
    }
    assert!(rec.len() <= 4600, "recipes too long: {} chars", rec.len());
    assert!(rec.len() >= 1500, "recipes too short: {} chars", rec.len());

    // fields without a protocol colon hints at fields:<proto> + protocols.
    let err = s.inspect(Some("fields")).unwrap_err().to_string();
    assert!(err.contains("fields:<proto>"), "err: {err}");
    assert!(err.contains("tcp") && err.contains("http"), "err: {err}");
    let err = s.inspect(Some("protocol")).unwrap_err().to_string();
    assert!(err.contains("protocol:<proto>"), "err: {err}");

    // Unknown topics get closest-match suggestions.
    let err = s.inspect(Some("receipes")).unwrap_err().to_string();
    assert!(err.contains("did you mean recipes?"), "err: {err}");
    let err = s.inspect(Some("bogus-topic")).unwrap_err().to_string();
    assert!(err.contains("unknown topic") && err.contains("inspect()"), "err: {err}");

    // Unknown protocol prefixes get suggestions or a protocol-list hint.
    let err = s.inspect(Some("fields:tccp")).unwrap_err().to_string();
    assert!(err.contains("did you mean fields:tcp?"), "err: {err}");
    // Near-miss protocol name gets a suggestion.
    let err = s.inspect(Some("fields:nope")).unwrap_err().to_string();
    assert!(err.contains("did you mean fields:"), "err: {err}");
    // Far-away protocol name points at the protocol list.
    let err = s.inspect(Some("fields:zzzzz")).unwrap_err().to_string();
    assert!(err.contains("inspect(\"protocols\")"), "err: {err}");
    let err = s.inspect(Some("protocol:zzzzz")).unwrap_err().to_string();
    assert!(err.contains("inspect(\"protocols\")"), "err: {err}");
}

#[test]
fn schema_topic_does_not_claim_dsl_undo_command() {
    let s = Session::new();
    let schema = s.inspect(Some("schema")).unwrap();
    assert!(!schema.contains("undo() reverts"), "schema: {schema}");
    assert!(schema.contains("not a DSL command"), "schema: {schema}");
    assert!(schema.contains("tx"), "schema: {schema}");
}

// ---------------------------------------------------------------------------
// summary lists findings
// ---------------------------------------------------------------------------

#[test]
fn summary_lists_findings_compactly() {
    let p = sample_capture("summary");
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));
    let out = assert_ok(s.eval("summary()", false));
    assert_eq!(out.data["findings_count"], 1);
    assert!(out.text.contains("findings:"), "text: {}", out.text);
    assert!(out.text.contains("[info] http_cleartext"), "text: {}", out.text);
    assert!(out.text.contains("(frames 2,3)"), "text: {}", out.text);
    assert!(out.text.lines().count() <= 6, "text: {}", out.text);
    assert!(out.text.len() < 1000, "text: {}", out.text);
    // --json data shape is unchanged (structured summary, no outputs key).
    assert!(out.data.get("protocols").is_some());
    assert!(out.data.get("findings").is_none());
}

// ---------------------------------------------------------------------------
// Session default key (CLI --key)
// ---------------------------------------------------------------------------

#[test]
fn default_key_is_used_by_open_and_overridden_by_explicit_arg() {
    let p = sample_capture("default-key");
    let mut s = Session::new();
    s.set_default_key(Some("missing-default.pem".to_string()));
    let (_, cmd, msg) = expect_eval(s.eval(&open_cmd(&p), false).unwrap_err());
    assert_eq!(cmd, "open");
    assert!(msg.contains("missing-default.pem"), "msg: {}", msg);

    // Explicit inline key overrides the (missing) session default.
    let inline = "-----BEGIN RSA PRIVATE KEY-----\\nMIIBOgIBAAJBAKj34GkxFhD90vcN\\n-----END RSA PRIVATE KEY-----\\n";
    let script = format!("open(\"{}\", key=\"{}\")", p, inline);
    let out = assert_ok(s.eval(&script, false));
    assert_eq!(out.data["frames"], 3);

    // Inline PEM set as the default works and survives tx reset.
    s.set_default_key(Some(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcN\n-----END RSA PRIVATE KEY-----\n"
            .to_string(),
    ));
    let out = assert_ok(s.eval(&open_cmd(&p), false));
    assert_eq!(out.data["frames"], 3);
    s.tx("reset", None).unwrap();
    let out = assert_ok(s.eval(&open_cmd(&p), false));
    assert_eq!(out.data["frames"], 3);
}

// ---------------------------------------------------------------------------
// export_current_with options
// ---------------------------------------------------------------------------

#[test]
fn export_current_with_fields_mode_limit() {
    let p = sample_capture("export-with");
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));

    // CSV fields.
    let csv = temp_file("export-with-csv", "csv");
    let csv_s = csv.to_string_lossy().replace('\\', "/");
    let out = s
        .export_current_with(
            "csv",
            Some(&csv_s),
            None,
            Some(&["frame".to_string(), "frame.len".to_string()]),
            None,
            None,
        )
        .unwrap();
    assert_eq!(out.command, "export");
    let content = std::fs::read_to_string(&csv).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 4, "csv:\n{}", content);
    assert_eq!(lines[0], "frame,frame.len");

    // Stream export with hex mode and a byte limit.
    let txt = temp_file("export-with-stream", "txt");
    let txt_s = txt.to_string_lossy().replace('\\', "/");
    let out = s
        .export_current_with(
            "stream",
            Some(&txt_s),
            Some(0),
            None,
            Some("hex"),
            Some(16),
        )
        .unwrap();
    assert!(out.data["bytes_written"].as_u64().unwrap() > 0);
    let content = std::fs::read_to_string(&txt).unwrap();
    assert!(content.contains("47 45 54"), "stream hex export:\n{}", content);

    // Invalid mode and mode-less ascii default behavior.
    let bad = s.export_current_with("stream", Some(&txt_s), Some(0), None, Some("bogus"), None);
    match bad {
        Err(LangError::Argument(msg)) => assert!(msg.contains("invalid follow mode"), "msg: {}", msg),
        other => panic!("expected Argument error, got {:?}", other),
    }
    let out = s
        .export_current_with("stream", Some(&txt_s), Some(0), None, None, None)
        .unwrap();
    assert_eq!(out.command, "export");
    let content = std::fs::read_to_string(&txt).unwrap();
    assert!(content.contains("GET / HTTP/1.1"), "stream ascii export:\n{}", content);
}
