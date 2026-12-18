//! v0.3 DSL tests (M23): stats/endpoints/timeline, define/open schema wiring,
//! show ranges+raw, findings evidence, open(key,resolve,schema), prefilter
//! equivalence, inspect topics.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::pcap::write_pcapng;
use sharkpipe_core::{Capture, CompiledFilter, RawFrame};
use sharkpipe_lang::{LangError, Output, Session};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const MAC_C: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const MAC_S: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const IP_C: [u8; 4] = [10, 0, 0, 1];
const IP_S: [u8; 4] = [10, 0, 0, 2];
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
const RESP: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

const SCHEMA_JSON: &str = r#"{"name":"myproto","label":"My Protocol","match":{"ports":[9999],"proto":"udp"},"fields":[{"name":"myproto.type","label":"Type","offset":0,"size":2,"endian":"big","type":"u16"},{"name":"myproto.tag","label":"Tag","offset":2,"size":1,"type":"u8"}]}"#;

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

#[allow(clippy::too_many_arguments)]
fn ipv4_udp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut udp = Vec::new();
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut csum = Vec::new();
    csum.extend_from_slice(&src_ip);
    csum.extend_from_slice(&dst_ip);
    csum.push(0);
    csum.push(17);
    csum.extend_from_slice(&len.to_be_bytes());
    csum.extend_from_slice(&udp);
    let mut c = internet_checksum(&csum);
    if c == 0 {
        c = 0xffff;
    }
    udp[6..8].copy_from_slice(&c.to_be_bytes());

    let total = (20 + udp.len()) as u16;
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[4..6].copy_from_slice(&0x5678u16.to_be_bytes());
    ip.extend_from_slice(&src_ip);
    ip.extend_from_slice(&dst_ip);
    let ick = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ick.to_be_bytes());
    ip.extend_from_slice(&udp);

    let mut eth = Vec::new();
    eth.extend_from_slice(&dst_mac);
    eth.extend_from_slice(&src_mac);
    eth.extend_from_slice(&0x0800u16.to_be_bytes());
    eth.extend_from_slice(&ip);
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

/// 5-frame capture: TCP SYN + HTTP GET + HTTP 200 on stream 0, plus two UDP
/// datagrams to port 9999 carrying a custom binary layout (myproto schema).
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
    let f4 = ipv4_udp_frame(
        MAC_C,
        MAC_S,
        IP_C,
        IP_S,
        40000,
        9999,
        &[0x00, 0x01, 0x33, 0xaa, 0xbb],
    );
    let f5 = ipv4_udp_frame(
        MAC_C,
        MAC_S,
        IP_C,
        IP_S,
        40000,
        9999,
        &[0x00, 0x02, 0x44, 0xcc, 0xdd],
    );
    vec![
        raw_frame(1, 1_700_000_000, 0, f1),
        raw_frame(2, 1_700_000_000, 500_000_000, f2),
        raw_frame(3, 1_700_000_001, 0, f3),
        raw_frame(4, 1_700_000_001, 0, f4),
        raw_frame(5, 1_700_000_002, 0, f5),
    ]
}

fn temp_file(tag: &str, ext: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "sharkpipe-lang-v3-{}-{}-{}.{}",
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
    dsl(&p.to_string_lossy())
}

fn sample_capture(tag: &str) -> String {
    write_capture(tag, &sample_frames())
}

fn dsl(p: &str) -> String {
    p.replace('\\', "/")
}

fn open_cmd(p: &str) -> String {
    format!("open(\"{}\")", dsl(p))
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
// stats / endpoints / timeline
// ---------------------------------------------------------------------------

#[test]
fn stats_lists_flow_metrics() {
    let p = sample_capture("stats");
    let mut s = Session::new();
    let out = assert_ok(s.eval(&format!("{} | stats()", open_cmd(&p)), false));
    assert_eq!(out.command, "stats");
    assert_eq!(out.data["total"], 2);
    let rows = out.data["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let tcp = rows.iter().find(|r| r["proto"] == "tcp").unwrap();
    assert_eq!(tcp["stream"], 0);
    assert_eq!(tcp["client"], "10.0.0.1:12345");
    assert_eq!(tcp["server"], "10.0.0.2:80");
    assert_eq!(tcp["packets"], 3);
    assert!(tcp["bytes"].as_u64().unwrap() > 0);
    assert!((tcp["duration"].as_f64().unwrap() - 1.0).abs() < 1e-6);
    assert!(tcp["bytes_c2s"].as_u64().unwrap() > 0);
    assert!(tcp["bytes_s2c"].as_u64().unwrap() > 0);
    assert_eq!(tcp["retransmissions"], 0);
    assert_eq!(tcp["dup_acks"], 0);
    assert_eq!(tcp["zero_windows"], 0);
    assert!(tcp["rtt_avg"].is_number(), "rtt_avg: {}", tcp["rtt_avg"]);
    let udp = rows.iter().find(|r| r["proto"] == "udp").unwrap();
    assert_eq!(udp["packets"], 2);
    assert!(udp["rtt_avg"].is_null());

    assert!(
        out.text.starts_with("#0 tcp 10.0.0.1:12345 -> 10.0.0.2:80  3 pkts"),
        "text: {}",
        out.text
    );
    assert!(out.text.contains("retrans=0"), "text: {}", out.text);
    assert!(out.text.contains("rtt_syn="), "text: {}", out.text);
    assert!(out.text.contains("rtt_avg="), "text: {}", out.text);

    // limit truncates, total preserved.
    let out = assert_ok(s.eval("stats(limit=1)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 1);
    assert_eq!(out.data["total"], 2);
    assert!(out.text.contains("1 more flows"), "text: {}", out.text);

    // Deterministic across fresh sessions.
    let mut s2 = Session::new();
    let out2 = assert_ok(s2.eval(&format!("{} | stats()", open_cmd(&p)), false));
    assert_eq!(out.data["total"], out2.data["total"]);
    assert_eq!(out.text.lines().count(), out2.text.lines().count());

    // No capture -> error.
    let mut empty = Session::new();
    let (_, cmd, msg) = expect_eval(empty.eval("stats()", false).unwrap_err());
    assert_eq!(cmd, "stats");
    assert!(msg.contains("no capture"), "msg: {}", msg);
}

#[test]
fn endpoints_lists_endpoint_stats() {
    let p = sample_capture("endpoints");
    let mut s = Session::new();
    let out = assert_ok(s.eval(&format!("{} | endpoints()", open_cmd(&p)), false));
    assert_eq!(out.command, "endpoints");
    let rows = out.data["rows"].as_array().unwrap();
    assert!(!rows.is_empty());
    assert_eq!(out.data["total"].as_u64().unwrap() as usize, rows.len());
    for r in rows {
        assert!(r["addr"].is_string());
        assert!(r["port"].is_number());
        assert!(r["packets"].as_u64().unwrap() >= 1);
        assert_eq!(
            r["bytes"].as_u64().unwrap(),
            r["tx_bytes"].as_u64().unwrap() + r["rx_bytes"].as_u64().unwrap()
        );
    }
    // Sorted by bytes descending.
    let bytes: Vec<u64> = rows.iter().map(|r| r["bytes"].as_u64().unwrap()).collect();
    let mut sorted = bytes.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(bytes, sorted);
    assert!(rows.iter().any(|r| r["addr"] == "10.0.0.1" && r["port"] == 12345));
    assert!(out.text.contains("10.0.0.1:12345"), "text: {}", out.text);
    assert!(out.text.contains("pkts"), "text: {}", out.text);
    assert!(out.text.contains("tx=") && out.text.contains("rx="), "text: {}", out.text);

    // limit=1
    let out = assert_ok(s.eval("endpoints(limit=1)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 1);
    assert!(out.data["total"].as_u64().unwrap() >= 1);
    assert!(out.text.contains("more endpoints"), "text: {}", out.text);

    // limit=0 -> no rows, no "more" when total == 0? total > 0 -> shows note.
    let out = assert_ok(s.eval("endpoints(limit=0)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 0);
}

#[test]
fn timeline_buckets_frames_and_bytes() {
    let p = sample_capture("timeline");
    let mut s = Session::new();
    let out = assert_ok(s.eval(&format!("{} | timeline(bucket=1.0)", open_cmd(&p)), false));
    assert_eq!(out.command, "timeline");
    assert_eq!(out.data["total"], 3);
    let rows = out.data["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert!((rows[0]["start_sec"].as_f64().unwrap()).abs() < 1e-9);
    assert_eq!(rows[0]["frames"], 2); // t=0.0 and t=0.5
    assert!(rows[0]["bytes"].as_u64().unwrap() > 0);
    assert!((rows[1]["start_sec"].as_f64().unwrap() - 1.0).abs() < 1e-9);
    assert_eq!(rows[1]["frames"], 2); // t=1.0 (f3, f4)
    assert!((rows[2]["start_sec"].as_f64().unwrap() - 2.0).abs() < 1e-9);
    assert_eq!(rows[2]["frames"], 1); // t=2.0 (f5)
    let total_frames: u64 = rows.iter().map(|r| r["frames"].as_u64().unwrap()).sum();
    assert_eq!(total_frames, 5);

    assert!(out.text.starts_with("+0.000s  frames=2"), "text: {}", out.text);
    assert!(out.text.contains("+1.000s  frames=2"), "text: {}", out.text);
    assert!(out.text.contains("bytes="), "text: {}", out.text);

    // Finer bucket.
    let out = assert_ok(s.eval("timeline(bucket=0.5, limit=100)", false));
    let rows = out.data["rows"].as_array().unwrap();
    // offsets 0, 0.5, 1.0, 1.0, 2.0 -> buckets 0,1,2,4 (idx 3 empty)
    assert_eq!(out.data["total"], 5);
    let total_frames: u64 = rows.iter().map(|r| r["frames"].as_u64().unwrap()).sum();
    assert_eq!(total_frames, 5);

    // Limit truncates rows, keeps total.
    let out = assert_ok(s.eval("timeline(bucket=1.0, limit=1)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 1);
    assert_eq!(out.data["total"], 3);
    assert!(out.text.contains("more buckets"), "text: {}", out.text);

    // Invalid bucket.
    let (_, cmd, msg) = expect_eval(s.eval("timeline(bucket=0)", false).unwrap_err());
    assert_eq!(cmd, "timeline");
    assert!(msg.contains("bucket"), "msg: {}", msg);
}

// ---------------------------------------------------------------------------
// define / schema fields in filters
// ---------------------------------------------------------------------------

#[test]
fn define_inline_schema_enables_filter_and_select() {
    let p = sample_capture("define-inline");
    let mut s = Session::new();
    let script = format!(
        "define(schema='{}') | open(\"{}\") | filter(\"myproto.type == 1\") | select(frame, myproto.type, myproto.tag)",
        SCHEMA_JSON,
        dsl(&p)
    );
    let out = assert_ok(s.eval(&script, false));
    assert_eq!(out.command, "select");
    assert_eq!(out.data["matched_total"], 1);
    let rows = out.data["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0], "4");
    assert_eq!(rows[0][1], "1");
    assert_eq!(rows[0][2], "51");

    // Filter with the protocol name itself (extra field = protocol).
    let out = assert_ok(s.eval("filter(\"myproto\")", false));
    assert_eq!(out.data["matched"], 2);
    let out = assert_ok(s.eval("filter(\"myproto.tag == 0x44\")", false));
    assert_eq!(out.data["matched"], 1);
    let out = assert_ok(s.eval("select(frame, myproto.type)", false));
    assert_eq!(out.data["rows"][0][0], "5");
    assert_eq!(out.data["rows"][0][1], "2");

    // define output text / data.
    let mut s2 = Session::new();
    let out = assert_ok(s2.eval(&format!("define(schema='{}')", SCHEMA_JSON), false));
    assert_eq!(out.command, "define");
    assert_eq!(out.data["name"], "myproto");
    assert_eq!(out.data["redissected"], false);
    assert!(out.text.starts_with("defined schema 'myproto'"), "text: {}", out.text);
    let fields: Vec<&str> = out.data["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(fields.contains(&"myproto.type"));
    assert!(fields.contains(&"myproto.tag"));
    assert!(fields.contains(&"myproto"));
}

#[test]
fn define_from_file_after_open_redissects() {
    let p = sample_capture("define-file");
    let schema_path = temp_file("schema", "json");
    std::fs::write(&schema_path, SCHEMA_JSON).unwrap();
    let schema_s = dsl(&schema_path.to_string_lossy());

    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));
    // Before define the schema field is unknown.
    let (_, cmd, msg) = expect_eval(s.eval("filter(\"myproto.type == 1\")", false).unwrap_err());
    assert_eq!(cmd, "filter");
    assert!(msg.contains("unknown field"), "msg: {}", msg);

    // Filter first (saved), then define re-dissects and re-applies the filter.
    let out = assert_ok(s.eval("filter(\"udp.dstport == 9999\")", false));
    assert_eq!(out.data["matched"], 2);
    let out = assert_ok(s.eval(&format!("define(schema=\"{}\")", schema_s), false));
    assert_eq!(out.data["name"], "myproto");
    assert_eq!(out.data["redissected"], true);
    assert_eq!(out.data["selected"], 2, "filter re-applied after re-dissection");
    assert!(out.text.contains("re-dissected 5 frames"), "text: {}", out.text);

    // Dynamic fields now selectable on the restored selection.
    let out = assert_ok(s.eval("select(frame, myproto.type)", false));
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 2);
    assert_eq!(out.data["rows"][0][1], "1");
    assert_eq!(out.data["rows"][1][1], "2");

    // And filterable.
    let out = assert_ok(s.eval("filter(\"myproto.type == 2\")", false));
    assert_eq!(out.data["matched"], 1);
    let out = assert_ok(s.eval("select(frame, myproto.type, myproto.tag)", false));
    assert_eq!(out.data["rows"][0][0], "5");
    assert_eq!(out.data["rows"][0][1], "2");
    assert_eq!(out.data["rows"][0][2], "68");

    // Undo reverts the define (schema + capture).
    s.tx("undo", None).unwrap(); // undo filter(myproto.type == 2)
    s.tx("undo", None).unwrap(); // undo define
    let (_, _, msg) = expect_eval(s.eval("filter(\"myproto.type == 1\")", false).unwrap_err());
    assert!(msg.contains("unknown field"), "msg: {}", msg);
    // Selection from before define is still restored.
    let out = assert_ok(s.eval("filter(\"udp.dstport == 9999\")", false));
    assert_eq!(out.data["matched"], 2);
}

#[test]
fn open_schema_arg_and_invalid_inputs() {
    let p = sample_capture("open-schema");
    let schema_path = temp_file("open-schema-def", "json");
    std::fs::write(&schema_path, SCHEMA_JSON).unwrap();
    let schema_s = dsl(&schema_path.to_string_lossy());
    let mut s = Session::new();
    let script = format!(
        "open(\"{}\", schema=\"{}\") | filter(\"myproto.type == 1\") | select(frame, myproto.type)",
        dsl(&p),
        schema_s
    );
    let out = assert_ok(s.eval(&script, false));
    assert_eq!(out.data["matched_total"], 1);
    assert_eq!(out.data["rows"][0][0], "4");
    assert_eq!(out.data["rows"][0][1], "1");

    // Inline schema JSON via open(schema=...).
    let mut s2 = Session::new();
    let script = format!(
        "open(\"{}\", schema='{}') | filter(\"myproto.type == 2\")",
        dsl(&p),
        SCHEMA_JSON
    );
    let out = assert_ok(s2.eval(&script, false));
    assert_eq!(out.data["matched"], 1);

    // Invalid JSON.
    let mut s3 = Session::new();
    let (_, cmd, msg) = expect_eval(s3.eval("define(schema=\"{not json\")", false).unwrap_err());
    assert_eq!(cmd, "define");
    assert!(msg.contains("invalid schema JSON"), "msg: {}", msg);

    // Missing file.
    let (_, cmd, msg) = expect_eval(s3.eval("define(schema=\"no-such-schema.json\")", false).unwrap_err());
    assert_eq!(cmd, "define");
    assert!(msg.contains("schema"), "msg: {}", msg);

    // Missing argument.
    let (_, cmd, msg) = expect_eval(s3.eval("define()", false).unwrap_err());
    assert_eq!(cmd, "define");
    assert!(msg.contains("define requires"), "msg: {}", msg);

    // Semantically invalid schema (bad name).
    let bad = r#"{"name":"Bad Name","fields":[]}"#;
    let (_, cmd, msg) = expect_eval(s3.eval(&format!("define(schema='{}')", bad), false).unwrap_err());
    assert_eq!(cmd, "define");
    assert!(msg.contains("invalid"), "msg: {}", msg);
}

// ---------------------------------------------------------------------------
// open(key, resolve, schema)
// ---------------------------------------------------------------------------

#[test]
fn open_accepts_key_resolve_schema_args() {
    let p = sample_capture("open-key");
    let key_path = temp_file("key", "pem");
    std::fs::write(
        &key_path,
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcN\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();
    let key_s = dsl(&key_path.to_string_lossy());
    let schema_path = temp_file("open-key-schema", "json");
    std::fs::write(&schema_path, SCHEMA_JSON).unwrap();
    let schema_s = dsl(&schema_path.to_string_lossy());

    let mut s = Session::new();
    let script = format!(
        "open(\"{}\", key=\"{}\", resolve=false, schema=\"{}\")",
        dsl(&p),
        key_s,
        schema_s
    );
    let out = assert_ok(s.eval(&script, false));
    assert_eq!(out.command, "open");
    assert_eq!(out.data["frames"], 5);
    assert_eq!(out.data["invariants_ok"], true);

    // Missing key file -> clear error naming the path.
    let mut s2 = Session::new();
    let (_, cmd, msg) = expect_eval(
        s2.eval(&format!("open(\"{}\", key=\"missing-key.pem\")", dsl(&p)), false)
            .unwrap_err(),
    );
    assert_eq!(cmd, "open");
    assert!(msg.contains("key"), "msg: {}", msg);

    // Inline PEM is accepted too.
    let mut s3 = Session::new();
    let script = format!(
        "open(\"{}\", key=\"-----BEGIN RSA PRIVATE KEY-----\\nMIIBOgIBAAJBAKj34GkxFhD90vcN\\n-----END RSA PRIVATE KEY-----\\n\")",
        dsl(&p)
    );
    let out = assert_ok(s3.eval(&script, false));
    assert_eq!(out.command, "open");
    assert_eq!(out.data["frames"], 5);
}

// ---------------------------------------------------------------------------
// show ranges / raw
// ---------------------------------------------------------------------------

#[test]
fn show_ranges_and_raw() {
    let p = sample_capture("show-v3");
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));

    // Default output unchanged: no layers block, no raw dump, no range keys.
    let out = assert_ok(s.eval("show(frame=2)", false));
    assert!(!out.text.contains("layers:"), "text: {}", out.text);
    assert!(!out.text.contains("raw bytes"), "text: {}", out.text);
    assert!(out.data.get("raw").is_none());
    assert!(out.data["layers"][0].get("range").is_none());
    assert!(out.data["layers"][0].get("index").is_none());

    // ranges=true: per-layer byte ranges.
    let out = assert_ok(s.eval("show(frame=2, ranges=true)", false));
    assert!(out.text.contains("layers:"), "text: {}", out.text);
    let layers = out.data["layers"].as_array().unwrap();
    for (i, l) in layers.iter().enumerate() {
        assert_eq!(l["index"], i as u64);
        let range = l["range"].as_array().unwrap();
        assert_eq!(range.len(), 2);
        assert!(l["reassembled"].is_boolean());
    }
    let eth = layers.iter().find(|l| l["protocol"] == "eth").unwrap();
    assert_eq!(eth["range"], serde_json::json!([0, 14]));
    assert_eq!(eth["reassembled"], false);
    assert!(out.text.contains("#1 eth [0..14) len=14"), "text: {}", out.text);
    let ip = layers.iter().find(|l| l["protocol"] == "ip").unwrap();
    assert_eq!(ip["range"], serde_json::json!([14, 34]));
    assert!(out.text.contains("#2 ip [14..34) len=20"), "text: {}", out.text);
    // Reassembled layers are marked (if any).
    if let Some(re) = layers.iter().find(|l| l["reassembled"] == true) {
        assert_eq!(re["range"], serde_json::json!([0, 0]));
        assert!(out.text.contains("(reassembled)"), "text: {}", out.text);
    }

    // raw=true: hex+ASCII dump.
    let out = assert_ok(s.eval("show(frame=2, raw=true)", false));
    assert!(out.text.contains("raw bytes ("), "text: {}", out.text);
    assert!(out.text.contains("0000: "), "text: {}", out.text);
    assert!(out.text.contains("|"), "text: {}", out.text);
    let raw = &out.data["raw"];
    assert!(raw["hex"].as_str().unwrap().starts_with("020000000002"));
    assert_eq!(raw["truncated"], false);
    assert_eq!(raw["bytes"], raw["total_bytes"]);
    assert_eq!(
        raw["hex"].as_str().unwrap().len(),
        raw["total_bytes"].as_u64().unwrap() as usize * 2
    );

    // limit truncates the raw dump (capped at 1024).
    let out = assert_ok(s.eval("show(frame=2, raw=true, limit=16)", false));
    assert_eq!(out.data["raw"]["bytes"], 16);
    assert_eq!(out.data["raw"]["truncated"], true);
    assert!(out.text.contains("more bytes"), "text: {}", out.text);
    let out = assert_ok(s.eval("show(frame=2, raw=true, limit=999999)", false));
    assert_eq!(out.data["raw"]["bytes"], out.data["raw"]["total_bytes"]);

    // ranges + raw together.
    let out = assert_ok(s.eval("show(frame=1, ranges=true, raw=true)", false));
    assert!(out.text.contains("layers:"));
    assert!(out.text.contains("raw bytes ("));
    assert!(out.text.lines().count() <= 120);
}

// ---------------------------------------------------------------------------
// findings evidence
// ---------------------------------------------------------------------------

#[test]
fn findings_evidence_includes_frame_range_hex() {
    let p = sample_capture("findings-ev");
    let mut s = Session::new();
    assert_ok(s.eval(&open_cmd(&p), false));

    // Default unchanged.
    let out = assert_ok(s.eval("findings()", false));
    assert!(!out.text.contains("evidence:"), "text: {}", out.text);
    let arr = out.data["findings"].as_array().unwrap();
    assert!(!arr.is_empty());
    for f in arr {
        assert!(f.get("evidence").is_none());
    }

    // evidence=true appends evidence lines + JSON.
    let out = assert_ok(s.eval("findings(evidence=true)", false));
    assert!(out.text.contains("evidence: frame "), "text: {}", out.text);
    let arr = out.data["findings"].as_array().unwrap();
    assert!(arr
        .iter()
        .any(|f| f["category"].as_str().unwrap().contains("http")));
    let mut checked = 0;
    for f in arr {
        let ev = &f["evidence"];
        if ev.is_null() {
            continue;
        }
        checked += 1;
        assert!(ev["frame"].as_u64().unwrap() >= 1);
        assert!(ev["protocol"].is_string());
        assert!(ev["hex"].is_string());
        assert!(!ev["hex"].as_str().unwrap().is_empty(), "empty hex: {}", ev);
        assert!(ev["start"].as_u64().unwrap() < ev["end"].as_u64().unwrap());
        assert!(ev["length"].as_u64().unwrap() >= 1);
        assert!(ev["snippet_bytes"].as_u64().unwrap() <= 64);
        assert!(ev["ascii"].is_string());
    }
    assert!(checked >= 1, "expected at least one finding with evidence: {}", out.text);

    // Evidence is deterministic.
    let out2 = assert_ok(s.eval("findings(evidence=true)", false));
    assert_eq!(out.text, out2.text);
    assert_eq!(out.data, out2.data);

    // evidence=false keeps default shape.
    let out = assert_ok(s.eval("findings(evidence=false)", false));
    assert!(!out.text.contains("evidence:"));
    assert!(out.data["findings"][0].get("evidence").is_none());
}

// ---------------------------------------------------------------------------
// prefilter (filter pushdown) equivalence
// ---------------------------------------------------------------------------

#[test]
fn prefilter_matches_full_dissection_outputs() {
    let p = sample_capture("prefilter");
    // Sanity: the L2-L4 filter is eligible for the prefilter path.
    let elig = CompiledFilter::compile("tcp.dstport == 80")
        .unwrap()
        .analyze()
        .is_l2_l4_only;
    assert!(elig, "expected tcp.dstport == 80 to be L2-L4 only");

    // Script run in one eval (open + filter triggers the prefilter path).
    let script_select = format!(
        "open(\"{}\") | filter(\"tcp.dstport == 80\") | select(frame, ip.src, ip.dst, tcp.port, info)",
        dsl(&p)
    );
    let mut s_one = Session::new();
    let out_one = assert_ok(s_one.eval(&script_select, false));

    // Same statements split across evals (no prefilter possible).
    let mut s_multi = Session::new();
    assert_ok(s_multi.eval(&open_cmd(&p), false));
    assert_ok(s_multi.eval("filter(\"tcp.dstport == 80\")", false));
    let out_multi = assert_ok(s_multi.eval("select(frame, ip.src, ip.dst, tcp.port, info)", false));

    assert_eq!(out_one.data, out_multi.data);
    assert_eq!(out_one.text, out_multi.text);
    assert_eq!(out_one.data["matched_total"], 2);
    assert_eq!(out_one.data["rows"][0][0], "1");
    assert_eq!(out_one.data["rows"][1][0], "2");

    // Oracle from a full core dissection.
    let cap = Capture::from_file(&p).unwrap();
    let ids = cap.apply_filter(&CompiledFilter::compile("tcp.dstport == 80").unwrap());
    assert_eq!(ids, vec![1, 2]);

    // Lazy full re-dissection: an app-layer field after an L2-L4 filter works.
    let script_tls = format!(
        "open(\"{}\") | filter(\"tcp.dstport == 80\") | select(frame, tls.handshake.type)",
        dsl(&p)
    );
    let mut s_tls = Session::new();
    let out_tls = assert_ok(s_tls.eval(&script_tls, false));
    assert_eq!(out_tls.data["matched_total"], 2);
    assert_eq!(out_tls.data["rows"][0][1], "");

    let mut s_tls_multi = Session::new();
    assert_ok(s_tls_multi.eval(&open_cmd(&p), false));
    assert_ok(s_tls_multi.eval("filter(\"tcp.dstport == 80\")", false));
    let out_tls_multi = assert_ok(s_tls_multi.eval("select(frame, tls.handshake.type)", false));
    assert_eq!(out_tls.data, out_tls_multi.data);

    // App-layer info column after lazy re-dissection matches full dissection.
    let script_info = format!(
        "open(\"{}\") | filter(\"tcp.dstport == 80\") | select(frame, info)",
        dsl(&p)
    );
    let mut s_info = Session::new();
    let out_info = assert_ok(s_info.eval(&script_info, false));
    let mut s_info_multi = Session::new();
    assert_ok(s_info_multi.eval(&open_cmd(&p), false));
    assert_ok(s_info_multi.eval("filter(\"tcp.dstport == 80\")", false));
    let out_info_multi = assert_ok(s_info_multi.eval("select(frame, info)", false));
    assert_eq!(out_info.data, out_info_multi.data);

    // Second (app-layer) filter after the prefilted one: full rebuild first.
    let script_two = format!(
        "open(\"{}\") | filter(\"tcp.dstport == 80\") | filter(\"http\") | select(frame, info)",
        dsl(&p)
    );
    let mut s_two = Session::new();
    let out_two = assert_ok(s_two.eval(&script_two, false));
    let mut s_two_multi = Session::new();
    assert_ok(s_two_multi.eval(&open_cmd(&p), false));
    assert_ok(s_two_multi.eval("filter(\"tcp.dstport == 80\")", false));
    assert_ok(s_two_multi.eval("filter(\"http\")", false));
    let out_two_multi = assert_ok(s_two_multi.eval("select(frame, info)", false));
    assert_eq!(out_two.data, out_two_multi.data);
    assert_eq!(out_two.data["matched_total"], 2);

    // summary() after prefiltered filter shows the full protocol list.
    let script_sum = format!(
        "open(\"{}\") | filter(\"tcp.dstport == 80\") | summary()",
        dsl(&p)
    );
    let mut s_sum = Session::new();
    let out_sum = assert_ok(s_sum.eval(&script_sum, false));
    let mut s_sum_full = Session::new();
    let out_sum_full = assert_ok(s_sum_full.eval(&format!("{} | summary()", open_cmd(&p)), false));
    assert_eq!(out_sum.data, out_sum_full.data);
    assert_eq!(out_sum.text, out_sum_full.text);

    // Undo from a prefilted run restores the pre-filter state.
    let mut s_undo = Session::new();
    assert_ok(
        s_undo.eval(
            &format!("open(\"{}\") | filter(\"tcp.dstport == 80\") | select(frame)", dsl(&p)),
            false,
        ),
    );
    s_undo.tx("undo", None).unwrap();
    let out = assert_ok(s_undo.eval("select(frame)", false));
    assert_eq!(out.data["matched_total"], 5);
}

// ---------------------------------------------------------------------------
// inspect topics
// ---------------------------------------------------------------------------

#[test]
fn inspect_v3_topics_exist_and_document_features() {
    let s = Session::new();
    let top = s.inspect(None).unwrap();
    for needle in ["stats", "names", "schema", "evidence"] {
        assert!(top.contains(needle), "topics missing {}: {}", needle, top);
    }

    let dsl_text = s.inspect(Some("dsl")).unwrap();
    for cmd in [
        "open(",
        "summary(",
        "protocols(",
        "conversations(",
        "stats(",
        "endpoints(",
        "timeline(",
        "define(",
        "filter(",
        "select(",
        "limit(",
        "show(",
        "follow(",
        "findings(",
        "annotate(",
        "export(",
        "diff(",
    ] {
        assert!(dsl_text.contains(cmd), "dsl reference missing {}", cmd);
    }
    for term in ["key=", "resolve=", "schema=", "ranges=", "raw=", "evidence="] {
        assert!(dsl_text.contains(term), "dsl reference missing {}: {}", term, dsl_text);
    }
    assert!(dsl_text.len() < 8000, "dsl reference too long: {}", dsl_text.len());

    let fs = s.inspect(Some("filter-syntax")).unwrap();
    for term in ["eq", "ne", "gt", "&", "[0]", "len(", "upper", "lower", "..", "0x", "compile_with_extra_fields"] {
        assert!(fs.contains(term), "filter-syntax missing {}: {}", term, fs);
    }

    let stats = s.inspect(Some("stats")).unwrap();
    for term in ["stats(", "endpoints(", "timeline(", "rtt_syn", "rtt_avg", "bytes_c2s", "retransmissions", "start_sec"] {
        assert!(stats.contains(term), "stats topic missing {}: {}", term, stats);
    }

    let names = s.inspect(Some("names")).unwrap();
    for term in ["ip.src.resolved", "scope", "vendor", "service", "cert_subject", "resolve=true"] {
        assert!(names.contains(term), "names topic missing {}: {}", term, names);
    }

    let schema = s.inspect(Some("schema")).unwrap();
    for term in ["define(", "\"name\"", "\"match\"", "\"fields\"", "\"offset\"", "\"type\"", "myproto"] {
        assert!(schema.contains(term), "schema topic missing {}: {}", term, schema);
    }

    let ev = s.inspect(Some("evidence")).unwrap();
    for term in ["show(", "ranges=true", "raw=true", "findings(", "evidence=true", "hex"] {
        assert!(ev.contains(term), "evidence topic missing {}: {}", term, ev);
    }

    let out_schema = s.inspect(Some("output-schema")).unwrap();
    for term in ["stats:", "endpoints:", "timeline:", "define:", "evidence"] {
        assert!(out_schema.contains(term), "output-schema missing {}: {}", term, out_schema);
    }

    let g = s.inspect(Some("gbnf")).unwrap();
    for cmd in ["stats", "endpoints", "timeline", "define"] {
        assert!(g.contains(&format!("\"{}\"", cmd)), "gbnf missing {}", cmd);
    }
}
