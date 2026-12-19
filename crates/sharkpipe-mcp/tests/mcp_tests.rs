use serde_json::{json, Value};
use sharkpipe_core::pcap::write_pcapng;
use sharkpipe_core::RawFrame;
use sharkpipe_lang::Session;
use sharkpipe_mcp::{
    handle_request, print_config_json, tool_definitions, tool_schema_chars, TOOL_SCHEMA_MAX_CHARS,
};

/// Write a tiny 1-frame capture (ethernet + unknown ethertype -> data layer).
fn write_capture(tag: &str) -> String {
    let mut frame = vec![0u8; 14];
    frame[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    frame.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let raw = vec![RawFrame {
        number: 1,
        ts_sec: 1_700_000_000,
        ts_nsec: 0,
        captured_len: frame.len() as u32,
        original_len: frame.len() as u32,
        link_type: 1,
        interface_id: 0,
        data: frame,
    }];
    let bytes = write_pcapng(&raw);
    let path = std::env::temp_dir().join(format!(
        "sharkpipe-mcp-test-{}-{}.pcapng",
        std::process::id(),
        tag
    ));
    std::fs::write(&path, bytes).unwrap();
    path.to_string_lossy().replace('\\', "/")
}

fn call_tool(session: &mut Session, id: i64, name: &str, args: Value) -> Value {
    handle_request(
        session,
        req(
            Some(json!(id)),
            "tools/call",
            json!({"name": name, "arguments": args}),
        ),
    )
    .expect("tools/call must answer")
}

fn req(id: Option<Value>, method: &str, params: Value) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("jsonrpc".into(), json!("2.0"));
    obj.insert("method".into(), json!(method));
    if !params.is_null() {
        obj.insert("params".into(), params);
    }
    if let Some(id) = id {
        obj.insert("id".into(), id);
    }
    Value::Object(obj)
}

fn text_of(result: &Value) -> &str {
    result["content"][0]["text"].as_str().unwrap_or("")
}

#[test]
fn tool_definitions_shape() {
    let defs = tool_definitions();
    let arr = defs.as_array().expect("tool_definitions must be an array");
    assert_eq!(arr.len(), 4, "exactly 4 tools");
    let names: Vec<&str> = arr.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["eval", "inspect", "tx", "export"]);
    for t in arr {
        let desc = t["description"].as_str().unwrap_or("");
        assert!(!desc.is_empty(), "tool {} needs a description", t["name"]);
        let schema = &t["inputSchema"];
        assert_eq!(schema["type"], "object", "tool {} schema type", t["name"]);
        assert!(schema["properties"].is_object(), "tool {} properties", t["name"]);
    }
    // eval requires script
    let eval = &arr[0];
    assert_eq!(eval["inputSchema"]["required"], json!(["script"]));
    // tx action enum
    let tx = &arr[2];
    let actions = tx["inputSchema"]["properties"]["action"]["enum"]
        .as_array()
        .unwrap();
    for a in ["checkpoint", "rollback", "undo", "reset"] {
        assert!(actions.iter().any(|v| v == a), "tx enum missing {}", a);
    }
    // export format enum
    let export = &arr[3];
    let formats = export["inputSchema"]["properties"]["format"]["enum"]
        .as_array()
        .unwrap();
    for f in ["pcapng", "stream", "json", "csv", "findings"] {
        assert!(formats.iter().any(|v| v == f), "export enum missing {}", f);
    }
    // export gained fields/mode/limit
    let props = export["inputSchema"]["properties"].as_object().unwrap();
    for k in ["fields", "mode", "limit"] {
        assert!(props.contains_key(k), "export schema missing property {}", k);
    }
    assert_eq!(props["fields"]["type"], "array");
    assert_eq!(props["fields"]["items"]["type"], "string");
    let modes = props["mode"]["enum"].as_array().unwrap();
    for m in ["ascii", "hex", "raw"] {
        assert!(modes.iter().any(|v| v == m), "mode enum missing {}", m);
    }
    assert_eq!(props["limit"]["type"], "integer");
}

#[test]
fn schema_budget() {
    const { assert!(TOOL_SCHEMA_MAX_CHARS == 2800) };
    let chars = tool_schema_chars();
    println!("tool schema chars: {}", chars);
    assert!(
        chars <= TOOL_SCHEMA_MAX_CHARS,
        "tool schema {} chars exceeds budget {}",
        chars,
        TOOL_SCHEMA_MAX_CHARS
    );
}

#[test]
fn initialize_and_protocol_flow() {
    let mut session = Session::new();

    // initialize without protocolVersion -> default
    let resp = handle_request(&mut session, req(Some(json!(1)), "initialize", json!({})))
        .expect("initialize must answer");
    assert_eq!(resp["jsonrpc"], "2.0");
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
    assert!(resp["result"]["capabilities"]["tools"].is_object());
    assert_eq!(resp["result"]["serverInfo"]["name"], "sharkpipe");
    assert!(!resp["result"]["serverInfo"]["version"].as_str().unwrap().is_empty());
    let instructions = resp["result"]["instructions"]
        .as_str()
        .expect("initialize result must include instructions");
    assert!(instructions.contains("recipes"), "instructions: {}", instructions);
    assert!(instructions.contains("open("), "instructions: {}", instructions);

    // initialize echoes client protocolVersion
    let resp = handle_request(
        &mut session,
        req(
            Some(json!("abc")),
            "initialize",
            json!({"protocolVersion": "2025-03-26"}),
        ),
    )
    .unwrap();
    assert_eq!(resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(resp["id"], "abc");

    // notifications -> None
    assert!(handle_request(&mut session, req(None, "notifications/initialized", json!({}))).is_none());
    assert!(handle_request(&mut session, req(Some(json!(9)), "notifications/cancelled", json!({}))).is_none());
    assert!(handle_request(&mut session, req(None, "ping", json!({}))).is_none());

    // ping
    let resp = handle_request(&mut session, req(Some(json!(2)), "ping", json!({}))).unwrap();
    assert_eq!(resp["result"], json!({}));

    // tools/list
    let resp = handle_request(&mut session, req(Some(json!(3)), "tools/list", json!({}))).unwrap();
    assert_eq!(resp["result"]["tools"].as_array().unwrap().len(), 4);

    // tools/call inspect with no topic
    let resp = handle_request(
        &mut session,
        req(
            Some(json!(4)),
            "tools/call",
            json!({"name": "inspect", "arguments": {}}),
        ),
    )
    .unwrap();
    assert_eq!(resp["result"]["isError"], false);
    assert!(!text_of(&resp["result"]).is_empty(), "inspect(None) must return text");

    // tools/call tx reset
    let resp = handle_request(
        &mut session,
        req(
            Some(json!(5)),
            "tools/call",
            json!({"name": "tx", "arguments": {"action": "reset"}}),
        ),
    )
    .unwrap();
    assert_eq!(resp["result"]["isError"], false);
    assert!(!text_of(&resp["result"]).is_empty());

    // unknown method
    let resp = handle_request(&mut session, req(Some(json!(6)), "does/not/exist", json!({}))).unwrap();
    assert_eq!(resp["error"]["code"], -32601);
    assert_eq!(resp["id"], 6);

    // tools/call unknown tool -> tool error, isError true
    let resp = handle_request(
        &mut session,
        req(
            Some(json!(7)),
            "tools/call",
            json!({"name": "nope", "arguments": {}}),
        ),
    )
    .unwrap();
    assert_eq!(resp["result"]["isError"], true);
    assert!(text_of(&resp["result"]).contains("unknown tool"));
}

#[test]
fn malformed_arguments_produce_tool_errors() {
    let mut session = Session::new();

    // eval without script
    let resp = handle_request(
        &mut session,
        req(
            Some(json!(1)),
            "tools/call",
            json!({"name": "eval", "arguments": {}}),
        ),
    )
    .unwrap();
    assert_eq!(resp["result"]["isError"], true);
    assert!(text_of(&resp["result"]).contains("error"));

    // eval with wrong type for strict
    let resp = handle_request(
        &mut session,
        req(
            Some(json!(2)),
            "tools/call",
            json!({"name": "eval", "arguments": {"script": "summary()", "strict": "yes"}}),
        ),
    )
    .unwrap();
    assert_eq!(resp["result"]["isError"], true);

    // export without format
    let resp = handle_request(
        &mut session,
        req(
            Some(json!(3)),
            "tools/call",
            json!({"name": "export", "arguments": {}}),
        ),
    )
    .unwrap();
    assert_eq!(resp["result"]["isError"], true);

    // tx with wrong type for name
    let resp = handle_request(
        &mut session,
        req(
            Some(json!(4)),
            "tools/call",
            json!({"name": "tx", "arguments": {"action": "reset", "name": 5}}),
        ),
    )
    .unwrap();
    assert_eq!(resp["result"]["isError"], true);

    // arguments not an object
    let resp = handle_request(
        &mut session,
        req(
            Some(json!(5)),
            "tools/call",
            json!({"name": "eval", "arguments": "nope"}),
        ),
    )
    .unwrap();
    assert_eq!(resp["result"]["isError"], true);

    // valid eval that errors at runtime -> isError true with "error:"
    let resp = handle_request(
        &mut session,
        req(
            Some(json!(6)),
            "tools/call",
            json!({"name": "eval", "arguments": {"script": "summary()"}}),
        ),
    )
    .unwrap();
    assert_eq!(resp["result"]["isError"], true);
    assert!(text_of(&resp["result"]).starts_with("error:"));

    // missing tool name -> JSON-RPC invalid params
    let resp = handle_request(
        &mut session,
        req(Some(json!(7)), "tools/call", json!({"arguments": {}})),
    )
    .unwrap();
    assert_eq!(resp["error"]["code"], -32602);
}

#[test]
fn stdio_process_smoke() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_sharkpipe-mcp");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sharkpipe-mcp");
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(stdin, "{}", json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}})).unwrap();
        writeln!(stdin, "{}", json!({"jsonrpc":"2.0","method":"notifications/initialized"})).unwrap();
        writeln!(stdin, "this is not json").unwrap();
        writeln!(stdin, "{}", json!({"jsonrpc":"2.0","id":2,"method":"ping"})).unwrap();
    }
    // Close stdin so the server sees EOF and exits.
    drop(child.stdin.take());
    let stdout = child.stdout.take().unwrap();
    let lines: Vec<String> = BufReader::new(stdout)
        .lines()
        .map(|l| l.unwrap())
        .collect();
    let status = child.wait().unwrap();
    assert!(status.success(), "mcp server must exit cleanly on EOF");
    // initialize response, parse error, ping response (notification produces nothing)
    assert_eq!(lines.len(), 3, "unexpected lines: {:?}", lines);
    let r0: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(r0["id"], 1);
    assert_eq!(r0["result"]["serverInfo"]["name"], "sharkpipe");
    let r1: Value = serde_json::from_str(&lines[1]).unwrap();
    assert_eq!(r1["error"]["code"], -32700);
    assert!(r1["id"].is_null());
    let r2: Value = serde_json::from_str(&lines[2]).unwrap();
    assert_eq!(r2["id"], 2);
    assert_eq!(r2["result"], json!({}));
}

#[test]
fn eval_returns_structured_content_with_text() {
    let path = write_capture("eval-structured");
    let mut session = Session::new();

    // Multi-statement script: structuredContent is an Output object whose
    // data.outputs lists every statement in order.
    let resp = call_tool(
        &mut session,
        1,
        "eval",
        json!({"script": format!("open(\"{}\") | summary()", path)}),
    );
    let result = &resp["result"];
    assert_eq!(result["isError"], false);
    assert_eq!(result["content"][0]["type"], "text");
    let text = text_of(result);
    assert!(text.contains("opened "), "text: {}", text);
    assert!(text.contains("summary: "), "text: {}", text);
    let sc = &result["structuredContent"];
    assert_eq!(sc["command"], "multi");
    assert_eq!(sc["text"], text);
    let outputs = sc["data"]["outputs"].as_array().expect("outputs array");
    assert_eq!(outputs.len(), 2);
    assert_eq!(outputs[0]["command"], "open");
    assert_eq!(outputs[1]["command"], "summary");
    assert_eq!(outputs[1]["data"]["frames"], 1);

    // Single-statement script: structuredContent is the plain Output object.
    let resp = call_tool(
        &mut session,
        2,
        "eval",
        json!({"script": format!("open(\"{}\")", path)}),
    );
    let result = &resp["result"];
    assert_eq!(result["isError"], false);
    let sc = &result["structuredContent"];
    assert_eq!(sc["command"], "open");
    assert_eq!(sc["data"]["frames"], 1);
    assert!(sc["text"].as_str().unwrap().contains("opened "));
    assert!(sc["data"].get("outputs").is_none());

    // Errors stay plain text with isError=true and no structuredContent.
    let mut empty = Session::new();
    let resp = call_tool(&mut empty, 3, "eval", json!({"script": "summary()"}));
    assert_eq!(resp["result"]["isError"], true);
    assert!(text_of(&resp["result"]).starts_with("error:"));
    assert!(resp["result"].get("structuredContent").is_none());

    let _ = std::fs::remove_file(&path);
}

#[test]
fn mcp_errors_include_suggestions() {
    let path = write_capture("mcp-suggestions");
    let mut session = Session::new();

    let resp = call_tool(
        &mut session,
        1,
        "inspect",
        json!({"topic": "receipes"}),
    );
    assert_eq!(resp["result"]["isError"], true);
    assert!(
        text_of(&resp["result"]).contains("did you mean recipes?"),
        "text: {}",
        text_of(&resp["result"])
    );

    let resp = call_tool(&mut session, 2, "inspect", json!({"topic": "fields"}));
    assert_eq!(resp["result"]["isError"], true);
    assert!(text_of(&resp["result"]).contains("fields:<proto>"));

    let _ = call_tool(
        &mut session,
        3,
        "eval",
        json!({"script": format!("open(\"{}\")", path)}),
    );
    let resp = call_tool(
        &mut session,
        4,
        "eval",
        json!({"script": "select(ip.sr)"}),
    );
    assert_eq!(resp["result"]["isError"], true);
    assert!(
        text_of(&resp["result"]).contains("did you mean ip.src?"),
        "text: {}",
        text_of(&resp["result"])
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn export_tool_supports_fields_mode_limit() {
    let path = write_capture("export-opts");
    let mut session = Session::new();
    let _ = call_tool(
        &mut session,
        1,
        "eval",
        json!({"script": format!("open(\"{}\")", path)}),
    );

    let csv = std::env::temp_dir().join(format!(
        "sharkpipe-mcp-export-{}.csv",
        std::process::id()
    ));
    let csv_s = csv.to_string_lossy().to_string();
    let resp = call_tool(
        &mut session,
        2,
        "export",
        json!({
            "format": "csv",
            "path": csv_s,
            "fields": ["frame", "frame.number"]
        }),
    );
    assert_eq!(
        resp["result"]["isError"],
        false,
        "export failed: {}",
        text_of(&resp["result"])
    );
    assert!(text_of(&resp["result"]).starts_with("wrote "));
    let content = std::fs::read_to_string(&csv).expect("csv written");
    assert!(content.starts_with("frame,frame.number"), "csv:\n{}", content);

    // Invalid mode is reported as a tool error.
    let resp = call_tool(
        &mut session,
        3,
        "export",
        json!({"format": "csv", "path": csv.to_string_lossy(), "mode": "bogus"}),
    );
    assert_eq!(resp["result"]["isError"], true);
    assert!(text_of(&resp["result"]).contains("invalid follow mode"));

    // Wrong argument types are reported as tool errors.
    let resp = call_tool(
        &mut session,
        4,
        "export",
        json!({"format": "csv", "path": csv.to_string_lossy(), "fields": "frame"}),
    );
    assert_eq!(resp["result"]["isError"], true);
    assert!(text_of(&resp["result"]).contains("fields"));

    let resp = call_tool(
        &mut session,
        5,
        "export",
        json!({"format": "csv", "path": csv.to_string_lossy(), "limit": -1}),
    );
    assert_eq!(resp["result"]["isError"], true);
    assert!(text_of(&resp["result"]).contains("limit"));

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&csv);
}

#[test]
fn eval_budget_truncates_text_and_flags_structured_data() {
    let path = write_capture("budget");
    let mut session = Session::new();
    let resp = call_tool(
        &mut session,
        1,
        "eval",
        json!({"script": format!("open(\"{}\")", path)}),
    );
    assert_eq!(resp["result"]["isError"], false);

    // Measure the unbudgeted summary text to pick a budget that truncates it.
    let baseline = call_tool(&mut session, 2, "eval", json!({"script": "summary()"}));
    let baseline_text = text_of(&baseline["result"]).to_string();
    let l = baseline_text.chars().count();
    assert!(l > 80, "summary text too short for budget test: {:?}", baseline_text);
    let n = ((l - 1) / 4).max(20);

    // Set the budget via the DSL `budget(n)` statement.
    let resp = call_tool(
        &mut session,
        3,
        "eval",
        json!({"script": format!("budget({})", n)}),
    );
    let r = &resp["result"];
    assert_eq!(r["isError"], false, "budget() failed: {}", text_of(r));
    assert_eq!(r["structuredContent"]["command"], "budget");
    assert_eq!(r["structuredContent"]["data"]["max_tokens"], n);

    // Single-statement summary: truncated text, data.truncated=true, data intact.
    let resp = call_tool(&mut session, 4, "eval", json!({"script": "summary()"}));
    let r = &resp["result"];
    assert_eq!(r["isError"], false, "summary failed: {}", text_of(r));
    let text = text_of(r);
    assert!(text.contains("[truncated: "), "text: {}", text);
    assert!(
        text.chars().count() <= n * 4,
        "truncated text chars {} > {}",
        text.chars().count(),
        n * 4
    );
    let sc = &r["structuredContent"];
    assert_eq!(sc["command"], "summary");
    assert_eq!(sc["text"], text);
    assert_eq!(sc["data"]["truncated"], true);
    assert_eq!(sc["data"]["frames"], 1, "data itself is not truncated");

    // Multi-statement eval with an in-script budget: the truncated statement's
    // own data carries the flag under data.outputs[i].data.truncated.
    let resp = call_tool(
        &mut session,
        5,
        "eval",
        json!({"script": "budget(20) | summary()"}),
    );
    let r = &resp["result"];
    assert_eq!(r["isError"], false, "multi eval failed: {}", text_of(r));
    let text = text_of(r);
    assert!(text.contains("[truncated: "), "text: {}", text);
    let sc = &r["structuredContent"];
    assert_eq!(sc["command"], "multi");
    assert_eq!(sc["text"], text);
    let outputs = sc["data"]["outputs"].as_array().expect("outputs array");
    assert_eq!(outputs.len(), 2);
    assert_eq!(outputs[0]["command"], "budget");
    assert_eq!(outputs[1]["command"], "summary");
    assert_eq!(outputs[1]["data"]["truncated"], true);

    // The session budget also truncates the MCP inspect tool text.
    let resp = call_tool(&mut session, 6, "inspect", json!({"topic": "dsl"}));
    let r = &resp["result"];
    assert_eq!(r["isError"], false, "inspect failed: {}", text_of(r));
    let text = text_of(r);
    assert!(text.contains("[truncated: "), "text: {}", text);
    assert!(
        text.chars().count() <= 20 * 4,
        "inspect text chars {} > 80",
        text.chars().count()
    );

    // Clearing the budget restores full output.
    let _ = call_tool(&mut session, 7, "eval", json!({"script": "budget()"}));
    let resp = call_tool(&mut session, 8, "eval", json!({"script": "summary()"}));
    let r = &resp["result"];
    assert_eq!(r["isError"], false);
    assert!(!text_of(r).contains("[truncated: "), "text: {}", text_of(r));
    assert!(r["structuredContent"]["data"].get("truncated").is_none());

    let _ = std::fs::remove_file(&path);
}

#[test]
fn print_config_json_shape() {
    let exe = std::path::Path::new("C:\\opt\\sharkpipe\\sharkpipe.exe");
    let text = print_config_json(exe);
    let v: Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(v["mcpServers"]["sharkpipe"]["command"], json!("C:\\opt\\sharkpipe\\sharkpipe.exe"));
    assert_eq!(v["mcpServers"]["sharkpipe"]["args"], json!(["mcp"]));
    assert_eq!(v.as_object().unwrap().len(), 1);
}
