//! sharkpipe-mcp — stdio JSON-RPC 2.0 MCP server exposing exactly 4 tools
//! (`eval`, `inspect`, `tx`, `export`) behind a hard schema token budget.

use serde_json::{json, Map, Value};
use sharkpipe_lang::Session;
use std::io::{self, BufRead, Write};

/// Hard budget for the serialized `tools/list` payload (chars of JSON).
/// Roughly <= 800 o200k tokens.
pub const TOOL_SCHEMA_MAX_CHARS: usize = 2800;

/// The 4 tool definitions. Serialized size is bounded by [`TOOL_SCHEMA_MAX_CHARS`].
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "eval",
            "description": "Run a sharkpipe pipe script. Syntax: cmd() | cmd ...; commands: open(path, keylog?, tshark?, key?, resolve?, schema?), summary(), protocols(), conversations(limit), stats(limit), endpoints(limit), timeline(bucket), define(schema), filter(\"dfilter\"), select(fields..., limit), limit(n), show(frame, ranges?, raw?), follow(stream, mode), findings(severity, evidence?), annotate(frame, note), export(format, path). Example: open(\"a.pcapng\") | filter(\"tcp\") | select(frame, ip.src, tcp.port) | limit(20). Docs: inspect(\"dsl\"), inspect(\"recipes\"), inspect(\"stats\"/\"names\"/\"schema\"/\"evidence\"). Returns text + structuredContent (Output JSON); failures start with \"error:\".",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "script": {"type": "string", "description": "pipe script"},
                    "strict": {"type": "boolean", "description": "fail on invariant violations"}
                },
                "required": ["script"]
            }
        },
        {
            "name": "inspect",
            "description": "Progressive docs. Topics: dsl, recipes, filter-syntax, gbnf, protocols, stats, names, schema, ddl, asn1, evidence, fields:<proto>, protocol:<proto>, output-schema, limits. No topic lists them. Example: inspect(\"fields:tcp\").",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "topic": {"type": "string", "description": "topic name"}
                }
            }
        },
        {
            "name": "tx",
            "description": "Session snapshot ops: checkpoint saves a named snapshot, rollback restores it, undo reverts the last op, reset clears capture and selection.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["checkpoint", "rollback", "undo", "reset"]},
                    "name": {"type": "string", "description": "checkpoint name"}
                },
                "required": ["action"]
            }
        },
        {
            "name": "export",
            "description": "Export current selection: pcapng slice, stream text, json, csv, findings. path = output file; stream = index for stream; fields = columns for csv/json; mode = ascii|hex|raw; limit = max stream bytes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "format": {"type": "string", "enum": ["pcapng", "stream", "json", "csv", "findings"]},
                    "path": {"type": "string", "description": "output file"},
                    "stream": {"type": "integer", "description": "stream index"},
                    "fields": {"type": "array", "items": {"type": "string"}, "description": "csv/json columns"},
                    "mode": {"type": "string", "enum": ["ascii", "hex", "raw"], "description": "stream mode"},
                    "limit": {"type": "integer", "description": "stream byte cap"}
                },
                "required": ["format"]
            }
        }
    ])
}

/// Serialized character count of [`tool_definitions`] (the `tools/list` payload size).
pub fn tool_schema_chars() -> usize {
    serde_json::to_string(&tool_definitions())
        .map(|s| s.len())
        .unwrap_or(usize::MAX)
}

fn ok_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn err_result(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn tool_ok(text: &str) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": false})
}

fn tool_ok_structured(text: &str, structured: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
        "isError": false
    })
}

fn tool_error(text: &str) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": true})
}

/// Ready-to-paste MCP client configuration pointing at the absolute `exe`
/// path: `{"mcpServers":{"sharkpipe":{"command":...,"args":["mcp"]}}}`.
pub fn print_config_json(exe: &std::path::Path) -> String {
    let cfg = json!({
        "mcpServers": {
            "sharkpipe": {
                "command": exe.to_string_lossy(),
                "args": ["mcp"]
            }
        }
    });
    serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| "{}".to_string())
}

/// Handle a single JSON-RPC 2.0 message. Returns `None` for notifications
/// (no `id`, or methods under `notifications/`) which must not be answered.
pub fn handle_request(session: &mut Session, req: Value) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(err_result(Value::Null, -32600, "Invalid Request"));
    };
    let id = obj.get("id").cloned();
    let method = match obj.get("method").and_then(|m| m.as_str()) {
        Some(m) => m.to_string(),
        None => {
            return id.map(|_| err_result(Value::Null, -32600, "Invalid Request"));
        }
    };
    // Notifications: no id, or notifications/* prefix.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap_or(Value::Null);
    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    let result = match method.as_str() {
        "initialize" => {
            let protocol_version = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2024-11-05");
            json!({
                "protocolVersion": protocol_version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "sharkpipe", "version": env!("CARGO_PKG_VERSION")},
                "instructions": "sharkpipe MCP workflow: eval pipe scripts such as open(path) | summary(), then filter(\"dfilter\") | select(fields...) | limit(n) to narrow, show(frame) for one packet, follow(stream) to reassemble, findings() to audit. Call inspect(\"recipes\") for common scripts and inspect()/inspect(\"dsl\") to discover topics and fields. tx checkpoint/rollback/undo/reset manage session snapshots."
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools": tool_definitions()}),
        "tools/call" => match handle_tool_call(session, &params) {
            Ok(res) => res,
            Err((code, msg)) => return Some(err_result(id, code, &msg)),
        },
        _ => return Some(err_result(id, -32601, "Method not found")),
    };
    Some(ok_result(id, result))
}

fn opt_string(args: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("error: argument '{}' must be a string", key)),
    }
}

fn handle_tool_call(
    session: &mut Session,
    params: &Value,
) -> Result<Value, (i64, String)> {
    let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
        return Err((-32602, "Invalid params: missing tool name".to_string()));
    };
    let empty = Map::new();
    let args: &Map<String, Value> = match params.get("arguments") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(m)) => m,
        Some(_) => return Ok(tool_error("error: arguments must be an object")),
    };
    match name {
        "eval" => {
            let script = match args.get("script").and_then(|v| v.as_str()) {
                Some(s) => s,
                None => return Ok(tool_error("error: argument 'script' (string) is required")),
            };
            let strict = match args.get("strict") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Ok(tool_error("error: argument 'strict' must be a boolean"))
                }
            };
            Ok(match session.eval_all(script, strict) {
                Ok(outputs) => {
                    let combined = sharkpipe_lang::combine_outputs(&outputs);
                    let structured =
                        serde_json::to_value(&combined).unwrap_or(Value::Null);
                    tool_ok_structured(&combined.text, structured)
                }
                Err(e) => tool_error(&format!("error: {}", e)),
            })
        }
        "inspect" => {
            let topic = match opt_string(args, "topic") {
                Ok(t) => t,
                Err(msg) => return Ok(tool_error(&msg)),
            };
            Ok(match session.inspect(topic.as_deref()) {
                Ok(text) => match sharkpipe_lang::budget::apply_budget(
                    &text,
                    session.token_budget(),
                ) {
                    Ok((text, _truncated)) => tool_ok(&text),
                    Err(e) => tool_error(&format!("error: {}", e)),
                },
                Err(e) => tool_error(&format!("error: {}", e)),
            })
        }
        "tx" => {
            let action = match args.get("action").and_then(|v| v.as_str()) {
                Some(a) => a,
                None => return Ok(tool_error("error: argument 'action' (string) is required")),
            };
            let tx_name = match opt_string(args, "name") {
                Ok(n) => n,
                Err(msg) => return Ok(tool_error(&msg)),
            };
            Ok(match session.tx(action, tx_name.as_deref()) {
                Ok(text) => tool_ok(&text),
                Err(e) => tool_error(&format!("error: {}", e)),
            })
        }
        "export" => {
            let format = match args.get("format").and_then(|v| v.as_str()) {
                Some(f) => f,
                None => return Ok(tool_error("error: argument 'format' (string) is required")),
            };
            let path = match opt_string(args, "path") {
                Ok(p) => p,
                Err(msg) => return Ok(tool_error(&msg)),
            };
            let stream = match args.get("stream") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(n) if n <= u32::MAX as u64 => Some(n as u32),
                    _ => {
                        return Ok(tool_error(
                            "error: argument 'stream' must be a non-negative integer",
                        ))
                    }
                },
            };
            let fields = match args.get("fields") {
                None | Some(Value::Null) => None,
                Some(Value::Array(items)) => {
                    let mut out = Vec::with_capacity(items.len());
                    for it in items {
                        match it.as_str() {
                            Some(s) => out.push(s.to_string()),
                            None => {
                                return Ok(tool_error(
                                    "error: argument 'fields' must be an array of strings",
                                ))
                            }
                        }
                    }
                    Some(out)
                }
                Some(_) => {
                    return Ok(tool_error(
                        "error: argument 'fields' must be an array of strings",
                    ))
                }
            };
            let mode = match opt_string(args, "mode") {
                Ok(m) => m,
                Err(msg) => return Ok(tool_error(&msg)),
            };
            let limit = match args.get("limit") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(n) if n <= usize::MAX as u64 => Some(n as usize),
                    _ => {
                        return Ok(tool_error(
                            "error: argument 'limit' must be a non-negative integer",
                        ))
                    }
                },
            };
            Ok(match session.export_current_with(
                format,
                path.as_deref(),
                stream,
                fields.as_deref(),
                mode.as_deref(),
                limit,
            ) {
                Ok(out) => tool_ok(&out.text),
                Err(e) => tool_error(&format!("error: {}", e)),
            })
        }
        other => Ok(tool_error(&format!("unknown tool: {}", other))),
    }
}

/// Serve MCP over stdin/stdout using newline-delimited JSON-RPC 2.0.
/// Loops until EOF.
pub fn run_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut session = Session::new();
    for line in stdin.lock().lines() {
        let line = line?;
        let line = line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(line) {
            Ok(req) => handle_request(&mut session, req),
            Err(_) => Some(err_result(Value::Null, -32700, "Parse error")),
        };
        if let Some(resp) = resp {
            serde_json::to_writer(&mut out, &resp)?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
    }
    Ok(())
}
