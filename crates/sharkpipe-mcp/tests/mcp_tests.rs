use serde_json::{json, Value};
use sharkpipe_lang::Session;
use sharkpipe_mcp::{handle_request, tool_definitions, tool_schema_chars, TOOL_SCHEMA_MAX_CHARS};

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
