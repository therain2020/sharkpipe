//! Session state, Pipe DSL command evaluation and transaction helpers.

use crate::parse::{parse_script, Arg, Stmt, Value};
use crate::{inspect, LangError, Output};
use serde_json::{json, Value as JsonValue};
use sharkpipe_core::export::{export, ExportFormat, ExportRequest};
use sharkpipe_core::{Capture, CaptureOptions, CompiledFilter, FollowMode, Packet};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

const UNDO_CAP: usize = 32;
const SELECT_DEFAULT_LIMIT: usize = 50;
const SELECT_MAX_LIMIT: usize = 500;
const VALUE_MAX_CHARS: usize = 200;
const SHOW_MAX_LINES: usize = 120;
const SHOW_LINE_WIDTH: usize = 160;
const FOLLOW_DEFAULT_LIMIT: usize = 4096;
const FOLLOW_MAX_TEXT_LINES: usize = 200;
const CONVERSATIONS_DEFAULT_LIMIT: usize = 20;
const FINDINGS_DEFAULT_LIMIT: usize = 50;

#[derive(Clone)]
pub(crate) struct Snapshot {
    capture: Option<Arc<Capture>>,
    selection: Option<Vec<u32>>,
    annotations: BTreeMap<u32, String>,
}

pub struct Session {
    capture: Option<Arc<Capture>>,
    /// `None` = no filter applied (all frames).
    selection: Option<Vec<u32>>,
    annotations: BTreeMap<u32, String>,
    last_output: Option<Output>,
    /// Field list of the most recent `select`, so a trailing `limit(n)` can
    /// re-render the projection with the new cap instead of hiding the rows.
    last_select_fields: Option<Vec<String>>,
    checkpoints: Vec<(String, Snapshot)>,
    undo_stack: Vec<Snapshot>,
    cp_counter: u32,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

struct CmdArgs {
    pos: Vec<Value>,
    named: BTreeMap<String, Value>,
}

impl CmdArgs {
    fn new(args: Vec<Arg>) -> Self {
        let mut pos = Vec::new();
        let mut named = BTreeMap::new();
        for a in args {
            match a {
                Arg::Positional(v) => pos.push(v),
                Arg::Named(k, v) => {
                    named.insert(k, v);
                }
            }
        }
        CmdArgs { pos, named }
    }

    /// Named argument wins; otherwise positional argument at `pos_idx`.
    fn get(&self, name: &str, pos_idx: usize) -> Option<&Value> {
        self.named.get(name).or_else(|| self.pos.get(pos_idx))
    }
}

fn describe_value(v: &Value) -> String {
    match v {
        Value::Str(s) => format!("string {:?}", s),
        Value::Int(i) => format!("number {}", i),
        Value::Float(f) => format!("number {}", f),
        Value::Bool(b) => format!("boolean {}", b),
        Value::Ident(s) => format!("identifier '{}'", s),
        Value::List(_) => "list".to_string(),
    }
}

fn value_to_string(v: &Value) -> Result<String, String> {
    match v {
        Value::Str(s) => Ok(s.clone()),
        Value::Ident(s) => Ok(s.clone()),
        Value::Int(i) => Ok(i.to_string()),
        Value::Float(f) => Ok(f.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::List(_) => Err("expected a string value, got a list".to_string()),
    }
}

fn value_to_bool(v: &Value) -> Result<bool, String> {
    match v {
        Value::Bool(b) => Ok(*b),
        Value::Int(i) => Ok(*i != 0),
        Value::Ident(s) if s == "true" => Ok(true),
        Value::Ident(s) if s == "false" => Ok(false),
        other => Err(format!("expected a boolean, got {}", describe_value(other))),
    }
}

fn value_to_i64(v: &Value) -> Result<i64, String> {
    match v {
        Value::Int(i) => Ok(*i),
        Value::Float(f) => {
            if f.fract() == 0.0 && *f >= i64::MIN as f64 && *f <= i64::MAX as f64 {
                Ok(*f as i64)
            } else {
                Err(format!("expected an integer, got {}", f))
            }
        }
        Value::Str(s) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("expected an integer, got string {:?}", s)),
        Value::Ident(s) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("expected an integer, got identifier '{}'", s)),
        other => Err(format!("expected an integer, got {}", describe_value(other))),
    }
}

fn value_to_string_list(v: &Value) -> Result<Vec<String>, String> {
    match v {
        Value::List(items) => items.iter().map(value_to_string).collect(),
        single => Ok(vec![value_to_string(single)?]),
    }
}

fn parse_follow_mode(s: &str) -> Result<FollowMode, String> {
    match s.to_ascii_lowercase().as_str() {
        "ascii" => Ok(FollowMode::Ascii),
        "hex" => Ok(FollowMode::Hex),
        "raw" => Ok(FollowMode::Raw),
        other => Err(format!(
            "invalid follow mode '{}' (expected ascii, hex or raw)",
            other
        )),
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let keep = max.saturating_sub(3);
        let mut out: String = s.chars().take(keep).collect();
        out.push_str("...");
        out
    }
}

fn sanitize_inline(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\n' | '\r' | '\t' => ' ',
            other => other,
        })
        .collect()
}

fn fmt_bytes_human(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let bf = b as f64;
    if bf < KB {
        format!("{} B", b)
    } else if bf < MB {
        format!("{:.1} KB", bf / KB)
    } else if bf < GB {
        format!("{:.1} MB", bf / MB)
    } else {
        format!("{:.2} GB", bf / GB)
    }
}

fn summary_line(cap: &Capture, label: &str) -> String {
    let s = &cap.summary;
    format!(
        "{}: {} frames | {} | {:.3}s | {} streams | {} findings",
        label,
        s.frames,
        fmt_bytes_human(s.bytes),
        s.duration_s,
        s.streams,
        s.findings_count
    )
}

fn protocols_line(cap: &Capture) -> Option<String> {
    let list: Vec<String> = cap
        .summary
        .protocols
        .iter()
        .take(8)
        .map(|p| format!("{} {}", p.name, p.frames))
        .collect();
    if list.is_empty() {
        None
    } else {
        Some(format!("protocols: {}", list.join(", ")))
    }
}

fn open_text(cap: &Capture, path: &str) -> String {
    let mut lines = vec![summary_line(cap, &format!("opened {}", path))];
    if let Some(l) = protocols_line(cap) {
        lines.push(l);
    }
    lines.join("\n")
}

fn summary_text(cap: &Capture) -> String {
    let mut lines = vec![summary_line(cap, "summary")];
    if let Some(l) = protocols_line(cap) {
        lines.push(l);
    }
    lines.join("\n")
}

fn cell(p: &Packet, field: &str) -> String {
    const FRAME: &str = "frame";
    const INFO: &str = "info";
    let raw = match field {
        FRAME => p.meta.number.to_string(),
        INFO => p.info.clone(),
        _ => p
            .fields(field)
            .map(|f| f.display.clone())
            .collect::<Vec<_>>()
            .join(", "),
    };
    truncate_chars(&sanitize_inline(&raw), VALUE_MAX_CHARS)
}

impl Session {
    pub fn new() -> Session {
        Session {
            capture: None,
            selection: None,
            annotations: BTreeMap::new(),
            last_output: None,
            last_select_fields: None,
            checkpoints: Vec::new(),
            undo_stack: Vec::new(),
            cp_counter: 0,
        }
    }

    pub fn eval(&mut self, script: &str, strict: bool) -> Result<Output, LangError> {
        let parsed = parse_script(script)?;
        let mut last: Option<Output> = None;
        for (idx, stmt) in parsed.stmts.iter().enumerate() {
            match self.exec(stmt, strict) {
                Ok(out) => {
                    self.last_output = Some(out.clone());
                    last = Some(out);
                }
                Err(message) => {
                    return Err(LangError::Eval {
                        statement: idx + 1,
                        command: stmt.command.clone(),
                        message,
                    });
                }
            }
        }
        // parse_script guarantees at least one statement.
        Ok(last.expect("at least one statement"))
    }

    pub fn inspect(&self, topic: Option<&str>) -> Result<String, LangError> {
        inspect::inspect(topic)
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            capture: self.capture.clone(),
            selection: self.selection.clone(),
            annotations: self.annotations.clone(),
        }
    }

    fn restore(&mut self, snap: Snapshot) {
        self.capture = snap.capture;
        self.selection = snap.selection;
        self.annotations = snap.annotations;
    }

    fn push_undo(&mut self) {
        let snap = self.snapshot();
        if self.undo_stack.len() >= UNDO_CAP {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(snap);
    }

    fn require_capture(&self) -> Result<Arc<Capture>, String> {
        self.capture
            .clone()
            .ok_or_else(|| "no capture loaded; run open(path) first".to_string())
    }

    fn exec(&mut self, stmt: &Stmt, strict: bool) -> Result<Output, String> {
        let args = CmdArgs::new(stmt.args.clone());
        match stmt.command.as_str() {
            "open" => self.cmd_open(args, strict),
            "summary" => self.cmd_summary(args),
            "protocols" => self.cmd_protocols(args),
            "conversations" => self.cmd_conversations(args),
            "filter" => self.cmd_filter(args),
            "select" => self.cmd_select(args),
            "limit" => self.cmd_limit(args),
            "show" => self.cmd_show(args),
            "follow" => self.cmd_follow(args),
            "findings" => self.cmd_findings(args),
            "annotate" => self.cmd_annotate(args),
            "export" => self.cmd_export(args),
            "diff" => self.cmd_diff(args),
            other => Err(format!(
                "unknown command '{}'; run inspect(\"dsl\") for the command list",
                other
            )),
        }
    }

    fn cmd_open(&mut self, args: CmdArgs, strict: bool) -> Result<Output, String> {
        let path_v = args
            .get("path", 0)
            .ok_or_else(|| "open requires a path, e.g. open(\"capture.pcapng\")".to_string())?;
        let path = value_to_string(path_v)?;
        let max_frames = match args.get("max_frames", 1) {
            Some(v) => {
                let n = value_to_i64(v)?;
                if n < 0 {
                    return Err("max_frames must be >= 0".to_string());
                }
                Some(n as usize)
            }
            None => None,
        };
        let keylog_path = match args.get("keylog", 2) {
            Some(v) => Some(value_to_string(v)?),
            None => std::env::var("SSLKEYLOGFILE").ok(),
        };
        let keylog = match keylog_path {
            Some(kp) if !kp.is_empty() => {
                // Explicit keylog path must be readable; the SSLKEYLOGFILE env
                // fallback silently ignores a missing file.
                match std::fs::read_to_string(&kp) {
                    Ok(content) => Some(content),
                    Err(e) if args.get("keylog", 2).is_some() => {
                        return Err(format!("keylog '{}': {}", kp, e));
                    }
                    Err(_) => None,
                }
            }
            _ => None,
        };
        let use_tshark = match args.get("tshark", 3) {
            Some(v) => value_to_bool(v)?,
            None => false,
        };
        let options = CaptureOptions { keylog };
        let mut cap =
            Capture::from_file_with_options(&path, &options).map_err(|e| format!("open failed: {}", e))?;
        let cap = match max_frames {
            Some(n) if n < cap.raw.len() => {
                let mut raw = cap.raw.clone();
                raw.truncate(n);
                Capture::from_raw_with_options(path.clone(), raw, &options)
            }
            _ => cap,
        };
        let mut cap = cap;
        let mut bridge_note: Option<String> = None;
        if use_tshark {
            match sharkpipe_bridge::probe() {
                sharkpipe_bridge::BridgeStatus::Unavailable => {
                    bridge_note = Some("tshark not available; fallback skipped".to_string());
                }
                sharkpipe_bridge::BridgeStatus::Available { .. } => {
                    let report = sharkpipe_bridge::fallback_dissect(&mut cap.frames, Path::new(&path));
                    cap.recompute_derived();
                    bridge_note = Some(format!(
                        "tshark bridge: annotated {} frames",
                        report.frames_annotated
                    ));
                }
            }
        }
        self.push_undo();
        self.selection = None;
        self.annotations.clear();
        let invariants_ok = cap.invariants.ok;
        let content: String;
        {
            let cap_ref = &cap;
            content = open_text(cap_ref, &path);
        }
        let content = match bridge_note {
            Some(note) => format!("{}\n{}", content, note),
            None => content,
        };
        let arc = Arc::new(cap);
        self.capture = Some(arc.clone());
        if strict && !invariants_ok {
            let failed: Vec<String> = arc
                .invariants
                .checks
                .iter()
                .filter(|c| !c.ok)
                .map(|c| format!("{}: {}", c.name, c.detail))
                .collect();
            return Err(format!("invariant gate failed: {}", failed.join("; ")));
        }
        let mut data = match serde_json::to_value(&arc.summary).unwrap_or(JsonValue::Null) {
            JsonValue::Object(mut m) => {
                m.insert("invariants_ok".to_string(), json!(invariants_ok));
                m.insert("source".to_string(), json!(path));
                JsonValue::Object(m)
            }
            other => other,
        };
        if data.is_null() {
            data = json!({
                "invariants_ok": invariants_ok,
                "source": path,
            });
        }
        Ok(Output {
            command: "open".to_string(),
            text: content,
            data,
        })
    }

    fn cmd_summary(&mut self, _args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let data = serde_json::to_value(&cap.summary).unwrap_or(JsonValue::Null);
        Ok(Output {
            command: "summary".to_string(),
            text: summary_text(&cap),
            data,
        })
    }

    fn cmd_protocols(&mut self, _args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let data = json!({ "protocols": &cap.summary.protocols });
        let lines: Vec<String> = cap
            .summary
            .protocols
            .iter()
            .map(|p| format!("{} {} {} {}%", p.name, p.frames, p.bytes, p.pct))
            .collect();
        Ok(Output {
            command: "protocols".to_string(),
            text: lines.join("\n"),
            data,
        })
    }

    fn cmd_conversations(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let limit = match args.get("limit", 0) {
            Some(v) => {
                let n = value_to_i64(v)?;
                if n < 0 {
                    return Err("limit must be >= 0".to_string());
                }
                n as usize
            }
            None => CONVERSATIONS_DEFAULT_LIMIT,
        };
        let flows = cap.flows.flows();
        let total = flows.len();
        let mut rows: Vec<JsonValue> = Vec::new();
        let mut lines: Vec<String> = Vec::new();
        for f in flows.iter().take(limit) {
            let dur = (f.duration_s() * 1000.0).round() / 1000.0;
            let proto = f.key.transport.as_str();
            let server = f.server();
            rows.push(json!({
                "stream": f.stream,
                "proto": proto,
                "client": f.client.to_string(),
                "server": server.to_string(),
                "packets": f.packet_count(),
                "bytes": f.byte_count(),
                "duration_s": dur,
            }));
            lines.push(format!(
                "#{} {} {} -> {}  {} pkts  {}  {:.1}s",
                f.stream,
                proto,
                f.client,
                server,
                f.packet_count(),
                fmt_bytes_human(f.byte_count()),
                f.duration_s()
            ));
        }
        if total > limit {
            lines.push(format!("... ({} more flows)", total - limit));
        }
        if lines.is_empty() {
            lines.push("no conversations".to_string());
        }
        Ok(Output {
            command: "conversations".to_string(),
            text: lines.join("\n"),
            data: json!({ "rows": rows, "total": total }),
        })
    }

    fn cmd_filter(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let expr_v = args
            .get("expr", 0)
            .ok_or_else(|| "filter requires a quoted dfilter expression, e.g. filter(\"tcp\")".to_string())?;
        let expr = match expr_v {
            Value::Str(s) => s.clone(),
            other => {
                return Err(format!(
                    "filter expression must be a quoted string, got {}",
                    describe_value(other)
                ));
            }
        };
        let compiled = CompiledFilter::compile(&expr).map_err(|e| e.to_string())?;
        let ids = cap.apply_filter(&compiled);
        self.push_undo();
        let matched = ids.len();
        self.selection = Some(ids);
        let total = cap.frames.len();
        Ok(Output {
            command: "filter".to_string(),
            text: format!("filter matched {} of {} frames", matched, total),
            data: json!({ "matched": matched, "total": total }),
        })
    }

    fn cmd_select(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let mut fields: Vec<String> = Vec::new();
        for v in &args.pos {
            fields.push(value_to_string(v)?);
        }
        if let Some(fv) = args.named.get("fields") {
            for f in value_to_string_list(fv)? {
                fields.push(f);
            }
        }
        if fields.is_empty() {
            return Err(
                "select requires at least one field, e.g. select(frame, ip.src, info)".to_string(),
            );
        }
        let limit = match args.named.get("limit") {
            Some(v) => {
                let n = value_to_i64(v)?;
                if n < 0 {
                    return Err("limit must be >= 0".to_string());
                }
                n as usize
            }
            None => SELECT_DEFAULT_LIMIT,
        };
        let limit = limit.min(SELECT_MAX_LIMIT);
        self.last_select_fields = Some(fields.clone());
        Ok(self.build_select_output(&cap, &fields, limit, None))
    }

    fn build_select_output(
        &self,
        cap: &Capture,
        fields: &[String],
        limit: usize,
        total_override: Option<usize>,
    ) -> Output {
        let limit = limit.min(SELECT_MAX_LIMIT);
        let frames = cap.frames_in(self.selection.as_deref());
        let matched_total = total_override.unwrap_or(frames.len());
        let mut rows: Vec<Vec<String>> = Vec::new();
        for p in frames.iter().take(limit) {
            let row: Vec<String> = fields.iter().map(|f| cell(p, f)).collect();
            rows.push(row);
        }
        let truncated = matched_total > rows.len();
        let mut lines: Vec<String> = Vec::new();
        lines.push(fields.join("  "));
        if rows.is_empty() {
            lines.push("(no rows)".to_string());
        } else {
            for r in &rows {
                lines.push(r.join("  "));
            }
        }
        if truncated {
            lines.push(format!("... ({} more frames)", matched_total - rows.len()));
        }
        Output {
            command: "select".to_string(),
            text: lines.join("\n"),
            data: json!({
                "columns": fields,
                "rows": rows,
                "matched_total": matched_total,
                "truncated": truncated,
            }),
        }
    }

    fn cmd_limit(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let n_v = args
            .get("n", 0)
            .ok_or_else(|| "limit requires a positive frame count, e.g. limit(10)".to_string())?;
        let n = value_to_i64(n_v)?;
        if n <= 0 {
            return Err(format!("limit must be > 0 (got {})", n));
        }
        let n = n as usize;
        let prev_total = match &self.selection {
            None => cap.frames.len(),
            Some(sel) => sel.len(),
        };
        let new_sel: Vec<u32> = match &self.selection {
            None => cap.all_frame_ids().into_iter().take(n).collect(),
            Some(sel) => sel.iter().copied().take(n).collect(),
        };
        self.push_undo();
        let selected = new_sel.len();
        self.selection = Some(new_sel);
        // `select(...) | limit(n)` should keep showing the projected rows, re-capped.
        let after_select = self
            .last_output
            .as_ref()
            .map(|o| o.command == "select")
            .unwrap_or(false);
        if after_select {
            if let Some(fields) = self.last_select_fields.clone() {
                self.last_select_fields = Some(fields.clone());
                return Ok(self.build_select_output(&cap, &fields, n, Some(prev_total)));
            }
        }
        Ok(Output {
            command: "limit".to_string(),
            text: format!("selected {} frames", selected),
            data: json!({ "selected": selected }),
        })
    }

    fn cmd_show(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let frame_v = args
            .get("frame", 0)
            .ok_or_else(|| "show requires a frame number, e.g. show(frame=1)".to_string())?;
        let number = value_to_i64(frame_v)?;
        if number <= 0 || number > u32::MAX as i64 {
            return Err(format!("invalid frame number: {}", number));
        }
        let number = number as u32;
        let p = cap.frame(number).ok_or_else(|| {
            format!(
                "frame {} not found (capture has {} frames)",
                number,
                cap.frames.len()
            )
        })?;
        let layers_json: Vec<JsonValue> = p
            .layers
            .iter()
            .map(|l| {
                let fields: Vec<JsonValue> = l
                    .fields
                    .iter()
                    .map(|f| {
                        json!({
                            "field": f.name,
                            "value": truncate_chars(&sanitize_inline(&f.display), VALUE_MAX_CHARS),
                        })
                    })
                    .collect();
                json!({
                    "protocol": l.protocol,
                    "name": l.name,
                    "fields": fields,
                })
            })
            .collect();
        let data = json!({
            "frame": number,
            "info": p.info,
            "top_protocol": p.top_protocol,
            "layers": layers_json,
        });

        let mut lines: Vec<String> = Vec::new();
        lines.push(format!(
            "frame {} | {}",
            number,
            truncate_chars(&sanitize_inline(&p.info), VALUE_MAX_CHARS)
        ));
        for layer in &p.layers {
            let mut current = format!("[{}]", layer.protocol);
            let mut has_field = false;
            for f in &layer.fields {
                let val = truncate_chars(&sanitize_inline(&f.display), VALUE_MAX_CHARS);
                let seg = format!(" {}={}", f.name, val);
                if has_field
                    && current.chars().count() + seg.chars().count() > SHOW_LINE_WIDTH
                {
                    lines.push(current);
                    current = format!("  {}", seg.trim_start());
                } else {
                    current.push_str(&seg);
                }
                has_field = true;
            }
            lines.push(current);
        }
        for e in &p.expert {
            lines.push(format!("! [{}] {}", e.severity.as_str(), e.message));
        }
        if lines.len() > SHOW_MAX_LINES {
            let total = lines.len();
            lines.truncate(SHOW_MAX_LINES - 1);
            lines.push(format!(
                "... ({} more lines truncated)",
                total - (SHOW_MAX_LINES - 1)
            ));
        }
        Ok(Output {
            command: "show".to_string(),
            text: lines.join("\n"),
            data,
        })
    }

    fn cmd_follow(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let stream_v = args
            .get("stream", 0)
            .ok_or_else(|| "follow requires a stream index, e.g. follow(stream=0)".to_string())?;
        let stream_i = value_to_i64(stream_v)?;
        if stream_i < 0 || stream_i > u32::MAX as i64 {
            return Err(format!("invalid stream index: {}", stream_i));
        }
        let stream = stream_i as u32;
        let mode = match args.get("mode", 1) {
            Some(v) => parse_follow_mode(&value_to_string(v)?)?,
            None => FollowMode::Ascii,
        };
        let limit = match args.get("limit", 2) {
            Some(v) => {
                let n = value_to_i64(v)?;
                if n <= 0 {
                    return Err(format!("follow limit must be > 0 (got {})", n));
                }
                n as usize
            }
            None => FOLLOW_DEFAULT_LIMIT,
        };
        let res = cap
            .flows
            .follow(stream, mode, limit)
            .ok_or_else(|| format!("stream {} not found", stream))?;
        let dirs: Vec<JsonValue> = res
            .directions
            .iter()
            .map(|d| {
                json!({
                    "label": d.label,
                    "from": d.from.to_string(),
                    "to": d.to.to_string(),
                    "bytes": d.bytes,
                    "gaps": d.gaps.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
                    "truncated": d.truncated,
                    "content": d.content,
                })
            })
            .collect();
        let data = json!({
            "stream": res.stream,
            "transport": res.transport,
            "directions": dirs,
        });
        let mut lines: Vec<String> = Vec::new();
        for d in &res.directions {
            lines.push(format!(
                "# {} {} -> {} bytes={}{}",
                d.label,
                d.from,
                d.to,
                d.bytes,
                if d.truncated { " (truncated)" } else { "" }
            ));
            for ln in d.content.lines() {
                lines.push(ln.to_string());
            }
        }
        if lines.len() > FOLLOW_MAX_TEXT_LINES {
            let total = lines.len();
            lines.truncate(FOLLOW_MAX_TEXT_LINES - 1);
            lines.push(format!(
                "... ({} more lines truncated)",
                total - (FOLLOW_MAX_TEXT_LINES - 1)
            ));
        }
        Ok(Output {
            command: "follow".to_string(),
            text: lines.join("\n"),
            data,
        })
    }

    fn cmd_findings(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let severity = match args.get("severity", 0) {
            Some(v) => Some(value_to_string(v)?.to_ascii_lowercase()),
            None => None,
        };
        let limit = match args.get("limit", 1) {
            Some(v) => {
                let n = value_to_i64(v)?;
                if n < 0 {
                    return Err("limit must be >= 0".to_string());
                }
                n as usize
            }
            None => FINDINGS_DEFAULT_LIMIT,
        };
        let filtered: Vec<&sharkpipe_core::Finding> = cap
            .findings
            .iter()
            .filter(|f| {
                severity
                    .as_deref()
                    .map_or(true, |s| f.severity.eq_ignore_ascii_case(s))
            })
            .collect();
        let total = filtered.len();
        let shown: Vec<&sharkpipe_core::Finding> =
            filtered.into_iter().take(limit).collect();
        let mut lines: Vec<String> = Vec::new();
        for f in &shown {
            let frames: Vec<String> = f.frames.iter().map(|n| n.to_string()).collect();
            lines.push(format!(
                "[{}] {}: {} (frames {}) — {}",
                f.severity,
                f.category,
                f.title,
                frames.join(","),
                truncate_chars(&sanitize_inline(&f.detail), VALUE_MAX_CHARS)
            ));
        }
        if total > shown.len() {
            lines.push(format!("... ({} more findings)", total - shown.len()));
        }
        if lines.is_empty() {
            lines.push("no findings".to_string());
        }
        Ok(Output {
            command: "findings".to_string(),
            text: lines.join("\n"),
            data: json!({ "findings": shown, "total": total }),
        })
    }

    fn cmd_annotate(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let frame_v = args
            .get("frame", 0)
            .ok_or_else(|| "annotate requires frame and note, e.g. annotate(1, \"suspicious\")".to_string())?;
        let note_v = args
            .get("note", 1)
            .ok_or_else(|| "annotate requires frame and note, e.g. annotate(1, \"suspicious\")".to_string())?;
        let number = value_to_i64(frame_v)?;
        if number <= 0 || number > u32::MAX as i64 {
            return Err(format!("invalid frame number: {}", number));
        }
        let number = number as u32;
        if cap.frame(number).is_none() {
            return Err(format!(
                "frame {} not found (capture has {} frames)",
                number,
                cap.frames.len()
            ));
        }
        let note = value_to_string(note_v)?;
        self.push_undo();
        self.annotations.insert(number, note.clone());
        Ok(Output {
            command: "annotate".to_string(),
            text: format!("annotated frame {}", number),
            data: json!({ "frame": number, "note": note }),
        })
    }

    fn cmd_export(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let fmt_v = args
            .get("format", 0)
            .ok_or_else(|| "export requires a format: pcapng, stream, json, csv or findings".to_string())?;
        let fmt_s = value_to_string(fmt_v)?;
        let format = ExportFormat::parse(&fmt_s).ok_or_else(|| {
            format!(
                "unknown export format '{}' (expected pcapng, stream, json, csv or findings)",
                fmt_s
            )
        })?;
        let path = match args.get("path", 1) {
            Some(v) => value_to_string(v)?,
            None => {
                return Err(
                    "export requires a path argument, e.g. export(format=\"csv\", path=\"out.csv\")"
                        .to_string(),
                );
            }
        };
        let stream = match args.named.get("stream") {
            Some(v) => {
                let n = value_to_i64(v)?;
                if n < 0 || n > u32::MAX as i64 {
                    return Err(format!("invalid stream index: {}", n));
                }
                Some(n as u32)
            }
            None => None,
        };
        let fields: Option<Vec<String>> = match args.named.get("fields") {
            Some(v) => Some(value_to_string_list(v)?),
            None => None,
        };
        let mode = match args.named.get("mode") {
            Some(v) => parse_follow_mode(&value_to_string(v)?)?,
            None => FollowMode::Ascii,
        };
        let limit = match args.named.get("limit") {
            Some(v) => {
                let n = value_to_i64(v)?;
                if n < 0 {
                    return Err("limit must be >= 0".to_string());
                }
                Some(n as usize)
            }
            None => None,
        };
        self.do_export(&cap, format, &path, stream, fields.as_deref(), mode, limit)
    }

    #[allow(clippy::too_many_arguments)]
    fn do_export(
        &self,
        cap: &Capture,
        format: ExportFormat,
        path: &str,
        stream: Option<u32>,
        fields: Option<&[String]>,
        mode: FollowMode,
        limit: Option<usize>,
    ) -> Result<Output, String> {
        let req = ExportRequest {
            format,
            path,
            selection: self.selection.as_deref(),
            stream,
            fields,
            mode,
            limit,
        };
        let result = export(cap, &req).map_err(|e| format!("export failed: {}", e))?;
        let data = serde_json::to_value(&result).unwrap_or(JsonValue::Null);
        let text = format!("wrote {} bytes to {}", result.bytes_written, result.path);
        Ok(Output {
            command: "export".to_string(),
            text,
            data,
        })
    }

    fn cmd_diff(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let path_v = args
            .get("path", 0)
            .ok_or_else(|| "diff requires a path to another capture".to_string())?;
        let path = value_to_string(path_v)?;
        let other = Capture::from_file(&path).map_err(|e| format!("diff open failed: {}", e))?;
        let frames_delta = other.frames.len() as i64 - cap.frames.len() as i64;
        let cur_protos: BTreeSet<String> = cap
            .summary
            .protocols
            .iter()
            .map(|p| p.name.clone())
            .collect();
        let other_protos: BTreeSet<String> = other
            .summary
            .protocols
            .iter()
            .map(|p| p.name.clone())
            .collect();
        let protocols_added: Vec<String> = other_protos.difference(&cur_protos).cloned().collect();
        let protocols_removed: Vec<String> =
            cur_protos.difference(&other_protos).cloned().collect();
        let findings_delta = other.findings.len() as i64 - cap.findings.len() as i64;
        let data = json!({
            "frames_delta": frames_delta,
            "protocols_added": protocols_added,
            "protocols_removed": protocols_removed,
            "findings_delta": findings_delta,
        });
        let text = format!(
            "diff {}: frames {:+} | findings {:+} | protocols added [{}] removed [{}]",
            path,
            frames_delta,
            findings_delta,
            protocols_added.join(","),
            protocols_removed.join(",")
        );
        Ok(Output {
            command: "diff".to_string(),
            text,
            data,
        })
    }

    /// Export using the current selection (used by the MCP export tool).
    /// `path == None` defaults to `sharkpipe-export.<ext>` in the current directory.
    pub fn export_current(
        &mut self,
        format: &str,
        path: Option<&str>,
        stream: Option<u32>,
    ) -> Result<Output, LangError> {
        let cap = self
            .capture
            .clone()
            .ok_or_else(|| LangError::Argument("no capture loaded; run open(path) first".into()))?;
        let fmt = ExportFormat::parse(format)
            .ok_or_else(|| LangError::Argument(format!("unknown export format: {}", format)))?;
        let default_path;
        let path_str: &str = match path {
            Some(p) => p,
            None => {
                default_path = format!("sharkpipe-export.{}", fmt.as_str());
                &default_path
            }
        };
        let out = self
            .do_export(&cap, fmt, path_str, stream, None, FollowMode::Ascii, None)
            .map_err(LangError::Argument)?;
        self.last_output = Some(out.clone());
        Ok(out)
    }

    pub fn tx(&mut self, action: &str, name: Option<&str>) -> Result<String, LangError> {
        match action.to_ascii_lowercase().as_str() {
            "checkpoint" => {
                let cp_name = match name {
                    Some(n) if !n.trim().is_empty() => n.to_string(),
                    _ => {
                        self.cp_counter += 1;
                        format!("cp{}", self.cp_counter)
                    }
                };
                let snap = self.snapshot();
                self.checkpoints.push((cp_name.clone(), snap));
                Ok(format!(
                    "checkpoint '{}' saved ({} undo steps)",
                    cp_name,
                    self.undo_stack.len()
                ))
            }
            "rollback" => {
                let idx = match name {
                    Some(n) => self.checkpoints.iter().rposition(|(k, _)| k == n),
                    None => {
                        if self.checkpoints.is_empty() {
                            None
                        } else {
                            Some(self.checkpoints.len() - 1)
                        }
                    }
                };
                let idx = idx.ok_or_else(|| match name {
                    Some(n) => LangError::Tx(format!("checkpoint '{}' not found", n)),
                    None => LangError::Tx("no checkpoint to roll back to".to_string()),
                })?;
                let (cp_name, snap) = self.checkpoints.remove(idx);
                self.restore(snap);
                Ok(format!("rolled back to checkpoint '{}'", cp_name))
            }
            "undo" => {
                let snap = self
                    .undo_stack
                    .pop()
                    .ok_or_else(|| LangError::Tx("nothing to undo".to_string()))?;
                self.restore(snap);
                Ok(format!(
                    "undo applied ({} undo steps left)",
                    self.undo_stack.len()
                ))
            }
            "reset" => {
                self.capture = None;
                self.selection = None;
                self.annotations.clear();
                self.checkpoints.clear();
                self.undo_stack.clear();
                self.last_output = None;
                Ok("session reset".to_string())
            }
            other => Err(LangError::Tx(format!(
                "unknown tx action: {}",
                other
            ))),
        }
    }
}
