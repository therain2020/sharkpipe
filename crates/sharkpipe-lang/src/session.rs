//! Session state, Pipe DSL command evaluation and transaction helpers.

use crate::parse::{parse_script, Arg, Stmt, Value};
use crate::{inspect, LangError, Output};
use serde_json::{json, Value as JsonValue};
use sharkpipe_core::export::{export, ExportFormat, ExportRequest};
use sharkpipe_core::schema::{self, ProtoSchema};
use sharkpipe_core::tcpstat;
use sharkpipe_core::{Capture, CaptureOptions, CompiledFilter, FieldValue, FollowMode, Packet, RawFrame};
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
const STATS_DEFAULT_LIMIT: usize = 20;
const ENDPOINTS_DEFAULT_LIMIT: usize = 20;
const TIMELINE_DEFAULT_LIMIT: usize = 50;
const SHOW_RAW_DEFAULT_BYTES: usize = 256;
const SHOW_RAW_MAX_BYTES: usize = 1024;
const EVIDENCE_SNIPPET_BYTES: usize = 64;

/// Options captured at `open(...)` time so the capture can be rebuilt from its
/// raw frames (after `define`, or for lazy full re-dissection of a prefilted
/// capture).
#[derive(Clone)]
pub(crate) struct OpenCtx {
    source: String,
    keylog: Option<String>,
    key: Option<String>,
    resolve: bool,
    tshark: bool,
    /// Schemas passed inline via `open(..., schema=...)`.
    schemas: Vec<ProtoSchema>,
}

#[derive(Clone)]
pub(crate) struct Snapshot {
    capture: Option<Arc<Capture>>,
    selection: Option<Vec<u32>>,
    annotations: BTreeMap<u32, String>,
    schemas: Vec<ProtoSchema>,
    open_ctx: Option<OpenCtx>,
    last_filter_expr: Option<String>,
    partial_capture: bool,
    /// Session token budget (`budget(n)`); snapshotted so tx undo/rollback
    /// restore it.
    token_budget: Option<usize>,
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
    /// Protocol schemas registered with `define(schema=...)`.
    schemas: Vec<ProtoSchema>,
    /// How the current capture was opened (used to rebuild it from raw frames).
    open_ctx: Option<OpenCtx>,
    /// Last successful `filter(...)` expression (re-applied after re-dissection).
    last_filter_expr: Option<String>,
    /// True when the capture was opened with an L2–L4 prefilter and the stream
    /// post-pass was skipped; any further command rebuilds a full capture.
    partial_capture: bool,
    /// Prefilter handed by `eval` to the immediately following `open(...)`.
    pending_prefilter: Option<CompiledFilter>,
    /// Session-level default RSA key (PEM contents or a path to a PEM file),
    /// set by the CLI `--key` flag. `open(..., key=...)` overrides it.
    default_key: Option<String>,
    /// Session-level token budget set by the DSL `budget(n)` statement
    /// (chars/4 heuristic). Applied to the text of subsequent statement
    /// outputs; `budget()` clears it. `None` = unlimited.
    token_budget: Option<usize>,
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

fn value_to_f64(v: &Value) -> Result<f64, String> {
    match v {
        Value::Float(f) => Ok(*f),
        Value::Int(i) => Ok(*i as f64),
        Value::Str(s) => s
            .trim()
            .parse::<f64>()
            .map_err(|_| format!("expected a number, got string {:?}", s)),
        Value::Ident(s) => s
            .trim()
            .parse::<f64>()
            .map_err(|_| format!("expected a number, got identifier '{}'", s)),
        other => Err(format!("expected a number, got {}", describe_value(other))),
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

/// Apply a session token budget to one statement output: truncates `text`
/// (marker included) and, when truncation happened and `data` is a JSON
/// object, inserts `"truncated": true`. `data` is never truncated.
fn apply_statement_budget(out: &mut Output, budget: Option<usize>) -> Result<(), String> {
    let Some(n) = budget else {
        return Ok(());
    };
    let (text, truncated) = crate::budget::apply_budget(&out.text, Some(n))?;
    out.text = text;
    if truncated {
        if let JsonValue::Object(map) = &mut out.data {
            map.insert("truncated".to_string(), json!(true));
        }
    }
    Ok(())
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

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn spaced_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn ascii_preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

/// Hex+ASCII dump, 16 bytes per row: `offset: hex bytes |ascii|`.
fn hexdump(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        let mut hexpart = String::new();
        for i in 0..16 {
            if i == 8 {
                hexpart.push(' ');
            }
            match chunk.get(i) {
                Some(b) => hexpart.push_str(&format!("{:02x} ", b)),
                None => hexpart.push_str("   "),
            }
        }
        out.push(format!(
            "{:04x}: {} |{}|",
            row * 16,
            hexpart,
            ascii_preview(chunk)
        ));
    }
    out
}

fn fmt_rtt_ms(v: Option<f64>) -> String {
    match v {
        Some(sec) if sec.is_finite() => format!("{:.3}ms", sec * 1000.0),
        _ => "-".to_string(),
    }
}

/// Interpret a `schema` argument: inline JSON when it starts with `{`, else a
/// path to a JSON file. File paths are unavailable on wasm32 (no filesystem);
/// inline JSON keeps working there.
fn read_json_spec(spec: &str, what: &str) -> Result<String, String> {
    if spec.trim_start().starts_with('{') {
        Ok(spec.to_string())
    } else {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = what;
            Err(format!(
                "schema '{}': schema file paths are not available on wasm; pass inline JSON starting with '{{'",
                spec
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            std::fs::read_to_string(spec).map_err(|e| format!("{} '{}': {}", what, spec, e))
        }
    }
}

/// Interpret an RSA `key` argument (or session default): inline PEM when it
/// contains `-----BEGIN`, an empty string means no key, otherwise a path to
/// a PEM file. File paths are unavailable on wasm32 (no filesystem); inline
/// PEM keeps working there.
fn load_key_spec(spec: &str) -> Result<Option<String>, String> {
    if spec.contains("-----BEGIN") {
        Ok(Some(spec.to_string()))
    } else if spec.trim().is_empty() {
        Ok(None)
    } else {
        #[cfg(target_arch = "wasm32")]
        {
            Err(format!(
                "key '{}': key file paths are not available on wasm; pass the PEM contents inline (-----BEGIN ...)",
                spec
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Ok(Some(
                std::fs::read_to_string(spec).map_err(|e| format!("key '{}': {}", spec, e))?,
            ))
        }
    }
}

/// wasm32-unknown-unknown has no filesystem and no sockets: the DSL `open(path)`
/// command is rejected there, and `resolve=true` (online reverse DNS) reports a
/// dedicated error. No-op on native targets.
#[cfg(target_arch = "wasm32")]
fn check_open_supported(resolve: bool) -> Result<(), String> {
    if resolve {
        return Err("online reverse DNS (resolve=true) is not available on wasm".to_string());
    }
    Err(
        "open(path) is not available on wasm (no filesystem); the capture is supplied as sharkpipe_eval input bytes"
            .to_string(),
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn check_open_supported(_resolve: bool) -> Result<(), String> {
    Ok(())
}

/// Reject DSL commands that read/write filesystem paths on wasm32 with a clear
/// message; no-op on native targets.
#[cfg(target_arch = "wasm32")]
fn check_path_supported(what: &str) -> Result<(), String> {
    Err(format!("{} is not available on wasm (no filesystem)", what))
}

#[cfg(not(target_arch = "wasm32"))]
fn check_path_supported(_what: &str) -> Result<(), String> {
    Ok(())
}

/// Collect the byte range + hex snippet for a finding's first referenced frame.
struct Evidence {
    frame: u32,
    layer_index: usize,
    protocol: String,
    start: usize,
    end: usize,
    snippet_bytes: usize,
    hex: String,
    ascii: String,
}

impl Evidence {
    fn to_json(&self) -> JsonValue {
        json!({
            "frame": self.frame,
            "layer_index": self.layer_index,
            "protocol": self.protocol,
            "start": self.start,
            "end": self.end,
            "length": self.end.saturating_sub(self.start),
            "snippet_bytes": self.snippet_bytes,
            "truncated": self.snippet_bytes < self.end.saturating_sub(self.start),
            "hex": self.hex,
            "ascii": self.ascii,
        })
    }
}

/// Pick the layer a finding refers to: the protocol named by the category
/// prefix (e.g. `tcp_dup_ack` -> `tcp`, `http_basic_auth` -> `http`), or the
/// layer carrying a bad checksum for `checksum_bad`, falling back to the last
/// layer with a non-empty byte range.
fn pick_evidence_layer<'a>(p: &'a Packet, category: &str) -> Option<(usize, &'a sharkpipe_core::Layer)> {
    let has_range = |l: &sharkpipe_core::Layer| !l.reassembled && l.end > l.start;
    if category.starts_with("checksum") {
        if let Some(found) = p.layers.iter().enumerate().find(|(_, l)| {
            l.fields.iter().any(|f| {
                f.name.ends_with("checksum.status") && matches!(f.value, FieldValue::U64(0))
            })
        }) {
            return Some(found);
        }
    }
    let token = category.split('_').next().unwrap_or("");
    if !token.is_empty() {
        if let Some(found) = p
            .layers
            .iter()
            .enumerate()
            .find(|(_, l)| l.protocol == token && has_range(l))
        {
            return Some(found);
        }
    }
    let fallback = p
        .layers
        .iter()
        .enumerate()
        .rev()
        .find(|(_, l)| l.protocol != "frame" && has_range(l))
        .or_else(|| p.layers.iter().enumerate().rev().find(|(_, l)| has_range(l)));
    fallback
}

fn finding_evidence(cap: &Capture, f: &sharkpipe_core::Finding) -> Option<Evidence> {
    let frame = *f.frames.first()?;
    let pkt = cap.frame(frame)?;
    let raw = cap
        .raw
        .get((frame - 1) as usize)
        .map(|r| r.data.as_slice())
        .unwrap_or(&[]);
    let (layer_index, layer) = pick_evidence_layer(pkt, &f.category)?;
    let start = layer.start.min(raw.len());
    let end = layer.end.min(raw.len());
    let layer_bytes = if end > start { &raw[start..end] } else { &[][..] };
    let snippet = &layer_bytes[..layer_bytes.len().min(EVIDENCE_SNIPPET_BYTES)];
    Some(Evidence {
        frame,
        layer_index,
        protocol: layer.protocol.clone(),
        start,
        end,
        snippet_bytes: snippet.len(),
        hex: spaced_hex(snippet),
        ascii: ascii_preview(snippet),
    })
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
    const SUMMARY_FINDINGS_MAX: usize = 8;
    const SUMMARY_FINDING_FRAMES_MAX: usize = 8;
    let mut lines = vec![summary_line(cap, "summary")];
    if let Some(l) = protocols_line(cap) {
        lines.push(l);
    }
    if !cap.findings.is_empty() {
        lines.push("findings:".to_string());
        for f in cap.findings.iter().take(SUMMARY_FINDINGS_MAX) {
            let mut frames: Vec<String> = f
                .frames
                .iter()
                .take(SUMMARY_FINDING_FRAMES_MAX)
                .map(|n| n.to_string())
                .collect();
            if f.frames.len() > SUMMARY_FINDING_FRAMES_MAX {
                frames.push("...".to_string());
            }
            lines.push(format!(
                "  [{}] {}: {} (frames {})",
                f.severity,
                f.category,
                truncate_chars(&sanitize_inline(&f.title), 60),
                frames.join(",")
            ));
        }
        if cap.findings.len() > SUMMARY_FINDINGS_MAX {
            lines.push(format!(
                "  ... ({} more findings)",
                cap.findings.len() - SUMMARY_FINDINGS_MAX
            ));
        }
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
            schemas: Vec::new(),
            open_ctx: None,
            last_filter_expr: None,
            partial_capture: false,
            pending_prefilter: None,
            default_key: None,
            token_budget: None,
        }
    }

    /// Set a session-level default RSA private key for `open(...)` (PEM
    /// contents, or a path to a PEM file). An explicit `open(..., key=...)`
    /// argument still wins. Persists across `tx reset`.
    pub fn set_default_key(&mut self, key: Option<String>) {
        self.default_key = key;
    }

    /// Current session-level token budget (`budget(n)`), `None` when unlimited.
    pub fn token_budget(&self) -> Option<usize> {
        self.token_budget
    }

    /// Evaluate a script and return every top-level statement's output in
    /// order. Stops (returning the error) at the first failing statement.
    pub fn eval_all(&mut self, script: &str, strict: bool) -> Result<Vec<Output>, LangError> {
        let parsed = parse_script(script)?;
        // Never carry a prefilter over from a previous (failed) script.
        self.pending_prefilter = None;
        // Filter pushdown (M21): when the script starts with `open(...)` followed
        // immediately by `filter(expr)` and the filter only references L2–L4
        // fields, hand the compiled filter to `open` as a prefilter so the stream
        // post-pass can be skipped. Any later command that needs application
        // layers triggers a lazy full re-dissection from the raw frames
        // (`ensure_full_dissection`), restoring the same selection.
        let mut prefilter: Option<CompiledFilter> = None;
        let mut prefilter_filter_idx: Option<usize> = None;
        if parsed.stmts.len() >= 2
            && parsed.stmts[0].command == "open"
            && parsed.stmts[1].command == "filter"
        {
            let open_args = CmdArgs::new(parsed.stmts[0].args.clone());
            let open_uses_tshark = open_args
                .named
                .get("tshark")
                .and_then(|v| value_to_bool(v).ok())
                .unwrap_or(false);
            let filter_args = CmdArgs::new(parsed.stmts[1].args.clone());
            if !open_uses_tshark {
                if let Some(Value::Str(expr)) = filter_args.get("expr", 0) {
                    if let Ok(compiled) = self.compile_expr(expr) {
                        if compiled.analyze().is_l2_l4_only {
                            prefilter = Some(compiled);
                            prefilter_filter_idx = Some(1);
                        }
                    }
                }
            }
        }
        let mut outputs: Vec<Output> = Vec::with_capacity(parsed.stmts.len());
        for (idx, stmt) in parsed.stmts.iter().enumerate() {
            if idx == 0 {
                self.pending_prefilter = prefilter.take();
            }
            let allow_partial_filter = prefilter_filter_idx == Some(idx);
            // The session budget applies to the text of statements that run
            // after it was set: capture it before `exec` so `budget(n)`'s own
            // confirmation output is governed by the previous budget.
            // `budget` statements are never truncated themselves so that e.g.
            // `budget()` can always clear a too-small budget.
            let budget_for_stmt = if stmt.command == "budget" {
                None
            } else {
                self.token_budget
            };
            match self.exec(stmt, strict, allow_partial_filter) {
                Ok(mut out) => {
                    if let Err(message) = apply_statement_budget(&mut out, budget_for_stmt) {
                        return Err(LangError::Eval {
                            statement: idx + 1,
                            command: stmt.command.clone(),
                            message,
                        });
                    }
                    self.last_output = Some(out.clone());
                    outputs.push(out);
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
        Ok(outputs)
    }

    /// Evaluate a script and return the last statement's output (unchanged
    /// single-statement behavior). Use [`Session::eval_all`] +
    /// [`crate::combine_outputs`] to surface every statement's output.
    pub fn eval(&mut self, script: &str, strict: bool) -> Result<Output, LangError> {
        let mut outputs = self.eval_all(script, strict)?;
        Ok(outputs.pop().expect("at least one statement"))
    }

    /// Open an in-memory capture (used by the wasm binding, which has no
    /// filesystem). Mirrors the state a successful DSL `open(path)` leaves
    /// behind: the capture becomes current and selection, annotations and the
    /// last filter expression are reset. Applies the session's default key
    /// (inline PEM — paths fail on wasm with a clear error) and the session's
    /// registered schemas; never uses a prefilter, never prompts for tshark and
    /// never resolves hostnames online.
    pub fn open_bytes(&mut self, source: &str, bytes: &[u8]) -> Result<(), LangError> {
        let key = match &self.default_key {
            Some(spec) => load_key_spec(spec).map_err(LangError::Argument)?,
            None => None,
        };
        let options = CaptureOptions {
            keylog: None,
            key: key.clone(),
            resolve: false,
            schemas: self.schemas.clone(),
            prefilter: None,
        };
        let cap = Capture::from_bytes_with_options(source, bytes, &options)
            .map_err(|e| LangError::Argument(format!("open failed: {}", e)))?;
        self.push_undo();
        self.selection = None;
        self.annotations.clear();
        self.last_filter_expr = None;
        self.partial_capture = false;
        self.pending_prefilter = None;
        self.open_ctx = Some(OpenCtx {
            source: source.to_string(),
            keylog: None,
            key,
            resolve: false,
            tshark: false,
            schemas: Vec::new(),
        });
        self.capture = Some(Arc::new(cap));
        Ok(())
    }

    pub fn inspect(&self, topic: Option<&str>) -> Result<String, LangError> {
        inspect::inspect(topic)
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            capture: self.capture.clone(),
            selection: self.selection.clone(),
            annotations: self.annotations.clone(),
            schemas: self.schemas.clone(),
            open_ctx: self.open_ctx.clone(),
            last_filter_expr: self.last_filter_expr.clone(),
            partial_capture: self.partial_capture,
            token_budget: self.token_budget,
        }
    }

    fn restore(&mut self, snap: Snapshot) {
        self.capture = snap.capture;
        self.selection = snap.selection;
        self.annotations = snap.annotations;
        self.schemas = snap.schemas;
        self.open_ctx = snap.open_ctx;
        self.last_filter_expr = snap.last_filter_expr;
        self.partial_capture = snap.partial_capture;
        self.token_budget = snap.token_budget;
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

    /// Session schemas (`define`) plus any schema passed to the current `open`.
    fn schemas_with_extra(&self, extra: &[ProtoSchema]) -> Vec<ProtoSchema> {
        let mut out = self.schemas.clone();
        for s in extra {
            if !out.iter().any(|e| e.name == s.name) {
                out.push(s.clone());
            }
        }
        out
    }

    fn effective_schemas(&self) -> Vec<ProtoSchema> {
        let extra: &[ProtoSchema] = self
            .open_ctx
            .as_ref()
            .map(|c| c.schemas.as_slice())
            .unwrap_or(&[]);
        self.schemas_with_extra(extra)
    }

    /// Flattened schema field names (dotted fields + protocol names) accepted by
    /// `filter(...)`.
    fn extra_fields(&self) -> Vec<String> {
        let mut set: BTreeSet<String> = BTreeSet::new();
        for s in self.effective_schemas() {
            for f in s.field_names() {
                if !f.is_empty() {
                    set.insert(f);
                }
            }
        }
        set.into_iter().collect()
    }

    fn compile_expr(&self, expr: &str) -> Result<CompiledFilter, String> {
        let extra = self.extra_fields();
        let compiled = if extra.is_empty() {
            CompiledFilter::compile(expr)
        } else {
            CompiledFilter::compile_with_extra_fields(expr, &extra)
        };
        compiled.map_err(|e| match &e {
            // Unknown fields with an unknown protocol prefix get the same
            // protocol-list hint that select() reports.
            sharkpipe_core::FilterError::UnknownField { name } => {
                sharkpipe_core::filter::check_field_name(name, &extra)
                    .err()
                    .unwrap_or_else(|| e.to_string())
            }
            _ => e.to_string(),
        })
    }

    /// Capture options rebuilt from the last `open(...)` plus current schemas
    /// (never a prefilter: rebuilds are always full dissections).
    fn rebuild_options(&self) -> CaptureOptions {
        CaptureOptions {
            keylog: self.open_ctx.as_ref().and_then(|c| c.keylog.clone()),
            key: self.open_ctx.as_ref().and_then(|c| c.key.clone()),
            resolve: self.open_ctx.as_ref().map(|c| c.resolve).unwrap_or(false),
            schemas: self.effective_schemas(),
            prefilter: None,
        }
    }

    /// Dissect `raw` with `options`, re-applying the tshark bridge fallback when
    /// the capture was opened with `tshark=true`.
    fn dissect_full(&self, raw: Vec<RawFrame>, source: &str, options: &CaptureOptions) -> Capture {
        let mut cap = Capture::from_raw_with_options(source.to_string(), raw, options);
        if self.open_ctx.as_ref().map(|c| c.tshark).unwrap_or(false) {
            if let sharkpipe_bridge::BridgeStatus::Available { .. } = sharkpipe_bridge::probe() {
                sharkpipe_bridge::fallback_dissect(&mut cap.frames, Path::new(source));
                cap.recompute_derived();
            }
        }
        cap
    }

    fn raw_source(&self, cap: &Capture) -> String {
        self.open_ctx
            .as_ref()
            .map(|c| c.source.clone())
            .unwrap_or_else(|| cap.source.clone())
    }

    /// Lazy full re-dissection of a prefilted capture: rebuild from raw frames
    /// without prefilter and restore the selection from the last filter expr.
    fn ensure_full_dissection(&mut self) -> Result<(), String> {
        if !self.partial_capture {
            return Ok(());
        }
        let cap = self.require_capture()?;
        let raw = cap.raw.clone();
        let source = self.raw_source(&cap);
        let options = self.rebuild_options();
        let new_cap = self.dissect_full(raw, &source, &options);
        let sel = match &self.last_filter_expr {
            Some(expr) => {
                let compiled = self.compile_expr(expr)?;
                Some(new_cap.apply_filter(&compiled))
            }
            None => self.selection.clone(),
        };
        self.capture = Some(Arc::new(new_cap));
        self.selection = sel;
        self.partial_capture = false;
        Ok(())
    }

    /// Rebuild the open capture from its raw frames with the current schemas
    /// (used by `define`). Returns the frame count when a capture was rebuilt.
    fn redissect_with_schemas(&mut self) -> Result<Option<usize>, String> {
        let Some(cap) = self.capture.clone() else {
            return Ok(None);
        };
        let raw = cap.raw.clone();
        let source = self.raw_source(&cap);
        let options = self.rebuild_options();
        let new_cap = self.dissect_full(raw, &source, &options);
        let sel = match &self.last_filter_expr {
            Some(expr) => {
                let compiled = self.compile_expr(expr)?;
                Some(new_cap.apply_filter(&compiled))
            }
            None => self.selection.clone(),
        };
        let n = new_cap.frames.len();
        self.capture = Some(Arc::new(new_cap));
        self.selection = sel;
        self.partial_capture = false;
        Ok(Some(n))
    }

    fn exec(&mut self, stmt: &Stmt, strict: bool, allow_partial_filter: bool) -> Result<Output, String> {
        let cmd = stmt.command.as_str();
        // A prefilted capture lacks application layers; any command other than
        // `open` (and the filter that was itself pushed down) needs a full
        // re-dissection first. Semantics stay identical to a non-prefiltered run.
        if self.partial_capture && cmd != "open" && !(cmd == "filter" && allow_partial_filter) {
            self.ensure_full_dissection()?;
        }
        let args = CmdArgs::new(stmt.args.clone());
        match cmd {
            "open" => self.cmd_open(args, strict),
            "summary" => self.cmd_summary(args),
            "protocols" => self.cmd_protocols(args),
            "conversations" => self.cmd_conversations(args),
            "stats" => self.cmd_stats(args),
            "endpoints" => self.cmd_endpoints(args),
            "timeline" => self.cmd_timeline(args),
            "define" => self.cmd_define(args),
            "filter" => self.cmd_filter(args),
            "select" => self.cmd_select(args),
            "limit" => self.cmd_limit(args),
            "show" => self.cmd_show(args),
            "follow" => self.cmd_follow(args),
            "findings" => self.cmd_findings(args),
            "annotate" => self.cmd_annotate(args),
            "export" => self.cmd_export(args),
            "diff" => self.cmd_diff(args),
            "budget" => self.cmd_budget(args),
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
        let resolve = match args.named.get("resolve") {
            Some(v) => value_to_bool(v)?,
            None => false,
        };
        // wasm32: `open(path)` is rejected, and `resolve=true` reports a
        // dedicated "not available on wasm" error.
        check_open_supported(resolve)?;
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
        // key: path to an RSA private key PEM (or inline PEM). Falls back to
        // the session-level default (CLI --key).
        let key = match args.named.get("key") {
            Some(v) => load_key_spec(&value_to_string(v)?)?,
            None => match &self.default_key {
                Some(spec) => load_key_spec(spec)?,
                None => None,
            },
        };
        // schema: path to a schema JSON (or inline JSON), applied for this capture.
        let mut open_schemas: Vec<ProtoSchema> = Vec::new();
        if let Some(v) = args.named.get("schema") {
            let spec = value_to_string(v)?;
            let json = read_json_spec(&spec, "schema")?;
            let proto = schema::parse_schema(&json)?;
            proto.validate()?;
            open_schemas.push(proto);
        }
        let ctx = OpenCtx {
            source: path.clone(),
            keylog: keylog.clone(),
            key: key.clone(),
            resolve,
            tshark: use_tshark,
            schemas: open_schemas.clone(),
        };
        let prefilter = self.pending_prefilter.take();
        let partial = prefilter.is_some();
        let options = CaptureOptions {
            keylog,
            key,
            resolve,
            schemas: self.schemas_with_extra(&open_schemas),
            prefilter,
        };
        let cap =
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
        self.last_filter_expr = None;
        self.partial_capture = partial;
        self.open_ctx = Some(ctx);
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

    fn cmd_stats(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let limit = match args.get("limit", 0) {
            Some(v) => {
                let n = value_to_i64(v)?;
                if n < 0 {
                    return Err("limit must be >= 0".to_string());
                }
                n as usize
            }
            None => STATS_DEFAULT_LIMIT,
        };
        let metrics = tcpstat::flow_metrics(&cap.frames, &cap.flows);
        let total = metrics.len();
        let shown = &metrics[..total.min(limit)];
        let mut lines: Vec<String> = Vec::new();
        for m in shown {
            lines.push(format!(
                "#{} {} {} -> {}  {} pkts  {}  {:.3}s  c2s={} s2c={}  retrans={} dup_acks={} zero_win={}  rtt_syn={} rtt_avg={}",
                m.stream,
                m.proto,
                m.client,
                m.server,
                m.packets,
                fmt_bytes_human(m.bytes),
                m.duration,
                fmt_bytes_human(m.bytes_c2s),
                fmt_bytes_human(m.bytes_s2c),
                m.retransmissions,
                m.dup_acks,
                m.zero_windows,
                fmt_rtt_ms(m.rtt_syn),
                fmt_rtt_ms(m.rtt_avg)
            ));
        }
        if total > shown.len() {
            lines.push(format!("... ({} more flows)", total - shown.len()));
        }
        if lines.is_empty() {
            lines.push("no flows".to_string());
        }
        Ok(Output {
            command: "stats".to_string(),
            text: lines.join("\n"),
            data: json!({ "rows": shown, "total": total }),
        })
    }

    fn cmd_endpoints(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let limit = match args.get("limit", 0) {
            Some(v) => {
                let n = value_to_i64(v)?;
                if n < 0 {
                    return Err("limit must be >= 0".to_string());
                }
                n as usize
            }
            None => ENDPOINTS_DEFAULT_LIMIT,
        };
        let stats = tcpstat::endpoint_stats(&cap.frames);
        let total = stats.len();
        let shown = &stats[..total.min(limit)];
        let mut lines: Vec<String> = Vec::new();
        for e in shown {
            lines.push(format!(
                "{}:{}  {} pkts  {}  tx={} rx={}",
                e.addr,
                e.port,
                e.packets,
                fmt_bytes_human(e.bytes),
                fmt_bytes_human(e.tx_bytes),
                fmt_bytes_human(e.rx_bytes)
            ));
        }
        if total > shown.len() {
            lines.push(format!("... ({} more endpoints)", total - shown.len()));
        }
        if lines.is_empty() {
            lines.push("no endpoints".to_string());
        }
        Ok(Output {
            command: "endpoints".to_string(),
            text: lines.join("\n"),
            data: json!({ "rows": shown, "total": total }),
        })
    }

    fn cmd_timeline(&mut self, args: CmdArgs) -> Result<Output, String> {
        let cap = self.require_capture()?;
        let bucket = match args.get("bucket", 0) {
            Some(v) => value_to_f64(v)?,
            None => 1.0,
        };
        if !(bucket.is_finite() && bucket > 0.0) {
            return Err(format!("timeline bucket must be > 0 (got {})", bucket));
        }
        let limit = match args.get("limit", 1) {
            Some(v) => {
                let n = value_to_i64(v)?;
                if n < 0 {
                    return Err("limit must be >= 0".to_string());
                }
                n as usize
            }
            None => TIMELINE_DEFAULT_LIMIT,
        };
        let buckets = tcpstat::timeline(&cap.frames, bucket);
        let total = buckets.len();
        let origin = cap
            .frames
            .iter()
            .map(|p| p.meta.ts_epoch())
            .fold(f64::INFINITY, f64::min);
        let origin = if origin.is_finite() { origin } else { 0.0 };
        let mut lines: Vec<String> = Vec::new();
        let mut rows: Vec<JsonValue> = Vec::new();
        for b in buckets.iter().take(limit) {
            let rel = (b.start_sec - origin).max(0.0);
            lines.push(format!("+{:.3}s  frames={}  bytes={}", rel, b.frames, b.bytes));
            rows.push(json!({
                "start_sec": rel,
                "frames": b.frames,
                "bytes": b.bytes,
            }));
        }
        if total > rows.len() {
            lines.push(format!("... ({} more buckets)", total - rows.len()));
        }
        if lines.is_empty() {
            lines.push("no timeline buckets".to_string());
        }
        Ok(Output {
            command: "timeline".to_string(),
            text: lines.join("\n"),
            data: json!({ "bucket": bucket, "rows": rows, "total": total }),
        })
    }

    fn cmd_define(&mut self, args: CmdArgs) -> Result<Output, String> {
        let raw_v = args.get("schema", 0).ok_or_else(|| {
            "define requires a schema, e.g. define(schema=\"{...}\") or define(schema=\"myproto.json\")"
                .to_string()
        })?;
        let spec = value_to_string(raw_v)?;
        let json = read_json_spec(&spec, "schema")?;
        let proto = schema::parse_schema(&json)?;
        proto.validate()?;
        let name = proto.name.clone();
        let fields = proto.field_names();
        self.push_undo();
        match self.schemas.iter_mut().find(|s| s.name == name) {
            Some(existing) => *existing = proto,
            None => self.schemas.push(proto),
        }
        let redissected = self.redissect_with_schemas()?;
        let mut lines = vec![format!("defined schema '{}' ({} fields)", name, fields.len())];
        if let Some(n) = redissected {
            lines.push(format!(
                "re-dissected {} frames with {} schema(s)",
                n,
                self.effective_schemas().len()
            ));
        }
        let schemas: Vec<String> = self.schemas.iter().map(|s| s.name.clone()).collect();
        Ok(Output {
            command: "define".to_string(),
            text: lines.join("\n"),
            data: json!({
                "name": name,
                "fields": fields,
                "schemas": schemas,
                "redissected": redissected.is_some(),
                "selected": self.selection.as_ref().map(|s| s.len()),
            }),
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
        let compiled = self.compile_expr(&expr)?;
        let ids = cap.apply_filter(&compiled);
        self.push_undo();
        let matched = ids.len();
        self.selection = Some(ids);
        self.last_filter_expr = Some(expr);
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
        // Reject unknown field names (same suggestion errors as filter());
        // `frame` and `info` are pseudo-fields.
        let extra = self.extra_fields();
        for f in &fields {
            if f == "frame" || f == "info" {
                continue;
            }
            sharkpipe_core::filter::check_field_name(f, &extra)?;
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
        // The selection is now explicitly capped: keep it verbatim if the
        // capture is later re-dissected (instead of re-applying the filter).
        self.last_filter_expr = None;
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
        let show_ranges = match args.named.get("ranges") {
            Some(v) => value_to_bool(v)?,
            None => false,
        };
        let show_raw = match args.named.get("raw") {
            Some(v) => value_to_bool(v)?,
            None => false,
        };
        let raw_limit = match args.named.get("limit") {
            Some(v) => {
                let n = value_to_i64(v)?;
                if n < 0 {
                    return Err("limit must be >= 0".to_string());
                }
                (n as usize).min(SHOW_RAW_MAX_BYTES)
            }
            None => SHOW_RAW_DEFAULT_BYTES,
        };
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
            .enumerate()
            .map(|(i, l)| {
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
                let mut obj = json!({
                    "protocol": l.protocol,
                    "name": l.name,
                    "fields": fields,
                });
                if show_ranges {
                    obj["index"] = json!(i);
                    obj["range"] = json!([l.start, l.end]);
                    obj["reassembled"] = json!(l.reassembled);
                }
                obj
            })
            .collect();
        let mut data = json!({
            "frame": number,
            "info": p.info,
            "top_protocol": p.top_protocol,
            "layers": layers_json,
        });
        let raw_bytes: &[u8] = cap
            .raw
            .get((number - 1) as usize)
            .map(|r| r.data.as_slice())
            .unwrap_or(&[]);
        if show_raw {
            let shown = raw_bytes.len().min(raw_limit);
            data["raw"] = json!({
                "hex": to_hex(&raw_bytes[..shown]),
                "bytes": shown,
                "total_bytes": raw_bytes.len(),
                "truncated": shown < raw_bytes.len(),
            });
        }

        let mut lines: Vec<String> = Vec::new();
        lines.push(format!(
            "frame {} | {}",
            number,
            truncate_chars(&sanitize_inline(&p.info), VALUE_MAX_CHARS)
        ));
        if show_ranges {
            lines.push("layers:".to_string());
            for (i, l) in p.layers.iter().enumerate() {
                let len = l.end.saturating_sub(l.start);
                lines.push(format!(
                    "  #{} {} [{}..{}) len={}{}",
                    i,
                    l.protocol,
                    l.start,
                    l.end,
                    len,
                    if l.reassembled { " (reassembled)" } else { "" }
                ));
            }
        }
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
        if show_raw {
            let shown = raw_bytes.len().min(raw_limit);
            lines.push(format!(
                "raw bytes ({} of {}):",
                shown,
                raw_bytes.len()
            ));
            lines.extend(hexdump(&raw_bytes[..shown]));
            if shown < raw_bytes.len() {
                lines.push(format!(
                    "... ({} more bytes; raw limit is capped at {} via limit=)",
                    raw_bytes.len() - shown,
                    SHOW_RAW_MAX_BYTES
                ));
            }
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
        let evidence = match args.named.get("evidence") {
            Some(v) => value_to_bool(v)?,
            None => false,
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
        let mut findings_json: Vec<JsonValue> = Vec::new();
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
            let mut v = serde_json::to_value(*f).unwrap_or(JsonValue::Null);
            if evidence {
                if let Some(ev) = finding_evidence(&cap, f) {
                    lines.push(format!(
                        "  evidence: frame {} {} [{}..{}) len={} hex={} ascii=\"{}\"",
                        ev.frame,
                        ev.protocol,
                        ev.start,
                        ev.end,
                        ev.end.saturating_sub(ev.start),
                        if ev.snippet_bytes < ev.end.saturating_sub(ev.start) {
                            format!("{}...", ev.hex)
                        } else {
                            ev.hex.clone()
                        },
                        ev.ascii
                    ));
                    v["evidence"] = ev.to_json();
                }
            }
            findings_json.push(v);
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
            data: json!({ "findings": findings_json, "total": total }),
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
        check_path_supported("export(path)")?;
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
        check_path_supported("diff(path)")?;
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

    /// `budget(n)` sets the session token budget (applied to the TEXT of every
    /// subsequent statement output); `budget()` with no argument clears it.
    /// Structured `data` is never truncated; when a text truncation occurs on
    /// an output whose data is a JSON object, `data.truncated = true` is added.
    fn cmd_budget(&mut self, args: CmdArgs) -> Result<Output, String> {
        let v = args
            .named
            .get("tokens")
            .or_else(|| args.named.get("max_tokens"))
            .or_else(|| args.pos.first());
        match v {
            None => {
                self.push_undo();
                self.token_budget = None;
                Ok(Output {
                    command: "budget".to_string(),
                    text: "token budget cleared".to_string(),
                    data: json!({ "max_tokens": JsonValue::Null }),
                })
            }
            Some(v) => {
                let n = value_to_i64(v)?;
                if n < 1 {
                    return Err(format!(
                        "budget must be >= 1 (got {}); use budget() with no argument to clear",
                        n
                    ));
                }
                let n = usize::try_from(n).map_err(|_| format!("budget too large: {}", n))?;
                self.push_undo();
                self.token_budget = Some(n);
                Ok(Output {
                    command: "budget".to_string(),
                    text: format!("token budget set to {} tokens", n),
                    data: json!({ "max_tokens": n }),
                })
            }
        }
    }

    /// Export using the current selection (used by the MCP export tool).
    /// `path == None` defaults to `sharkpipe-export.<ext>` in the current directory.
    pub fn export_current(
        &mut self,
        format: &str,
        path: Option<&str>,
        stream: Option<u32>,
    ) -> Result<Output, LangError> {
        self.export_current_with(format, path, stream, None, None, None)
    }

    /// Like [`Session::export_current`] with the optional `fields`, `mode`
    /// (ascii/hex/raw for stream exports) and `limit` options supported by the
    /// DSL `export(...)` command.
    pub fn export_current_with(
        &mut self,
        format: &str,
        path: Option<&str>,
        stream: Option<u32>,
        fields: Option<&[String]>,
        mode: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Output, LangError> {
        if self.partial_capture {
            self.ensure_full_dissection().map_err(LangError::Argument)?;
        }
        let cap = self
            .capture
            .clone()
            .ok_or_else(|| LangError::Argument("no capture loaded; run open(path) first".into()))?;
        let fmt = ExportFormat::parse(format)
            .ok_or_else(|| LangError::Argument(format!("unknown export format: {}", format)))?;
        let mode = match mode {
            Some(m) => parse_follow_mode(m).map_err(LangError::Argument)?,
            None => FollowMode::Ascii,
        };
        let default_path;
        let path_str: &str = match path {
            Some(p) => p,
            None => {
                default_path = format!("sharkpipe-export.{}", fmt.as_str());
                &default_path
            }
        };
        let out = self
            .do_export(&cap, fmt, path_str, stream, fields, mode, limit)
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
                self.last_select_fields = None;
                self.schemas.clear();
                self.open_ctx = None;
                self.last_filter_expr = None;
                self.partial_capture = false;
                self.pending_prefilter = None;
                self.token_budget = None;
                Ok("session reset".to_string())
            }
            other => Err(LangError::Tx(format!(
                "unknown tx action: {}",
                other
            ))),
        }
    }
}
