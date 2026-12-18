//! Progressive-disclosure `inspect` topics.

use crate::gbnf::PIPE_DSL_GBNF;
use crate::LangError;
use sharkpipe_core::catalog::{self, FieldDef, ProtocolDef, PROTOCOLS};

pub fn inspect(topic: Option<&str>) -> Result<String, LangError> {
    match topic {
        None | Some("") | Some("topics") => Ok(topics_text()),
        Some("dsl") => Ok(dsl_text()),
        Some("filter-syntax") => Ok(filter_syntax_text()),
        Some("gbnf") => Ok(PIPE_DSL_GBNF.to_string()),
        Some("protocols") => Ok(protocols_text()),
        Some("output-schema") => Ok(output_schema_text()),
        Some("limits") => Ok(limits_text()),
        Some(t) => {
            if let Some(proto) = t.strip_prefix("fields:") {
                Ok(fields_text(proto)?)
            } else if let Some(proto) = t.strip_prefix("protocol:") {
                Ok(protocol_text(proto)?)
            } else {
                Err(LangError::Argument(format!("unknown topic: {}", t)))
            }
        }
    }
}

fn topics_text() -> String {
    [
        "dsl - Pipe DSL grammar, commands and examples",
        "filter-syntax - Wireshark-style display filter subset",
        "gbnf - GBNF grammar for constrained decoding",
        "fields:<proto> - field list for a protocol (e.g. fields:ip)",
        "protocol:<proto> - protocol summary and sample filters (e.g. protocol:tcp)",
        "output-schema - shape of the Output JSON returned by eval",
        "limits - row, value and buffer limits",
        "protocols - all supported protocol abbreviations",
    ]
    .join("\n")
}

fn dsl_text() -> String {
    let text = r##"Pipe DSL: statements separated by "|", ";" or newline; a trailing separator is allowed; "#" starts a comment to end of line.
Grammar: script := stmt (sep stmt)* ; stmt := IDENT "(" args? ")" ; args := arg ("," arg)* ","? ; arg := IDENT "=" value | value ; value := STRING | NUMBER | BOOL | dotted-IDENT | [values] | -NUMBER ; STRING := "..." or '...' (escapes \\ \" \' \n \t \r \xNN)

Commands:
  open(path, max_frames?, keylog?, tshark?)        load pcap/pcapng; resets filter/annotations; keylog=SSLKEYLOGFILE path (env SSLKEYLOGFILE fallback); tshark=true uses tshark fallback for unknown protocols; strict=true enforces invariants
  summary()                                        frames, bytes, duration, protocols, streams, findings count
  protocols()                                      protocol layer table: name frames bytes pct%
  conversations(limit=20)                          flows: stream proto client -> server packets bytes duration
  filter(expr)                                     apply dfilter (quoted string); sets frame selection
  select(fields..., limit=50)                      project fields over selection; pseudo-fields: frame, info
  limit(n)                                         cap selection to first n frames
  show(frame)                                      full field tree of one frame
  follow(stream, mode="ascii"|"hex"|"raw", limit=4096)  reassemble TCP/UDP stream content
  findings(severity?, limit=50)                    deterministic findings (severity: medium, low, info)
  annotate(frame, note)                            attach a session note to a frame
  export(format, path, stream?, fields=[..], mode?, limit?)  format: pcapng|stream|json|csv|findings
  diff(path)                                       compare summary/findings with another capture
Args may be positional or named; named list syntax: fields=[frame, ip.src, info].

Examples:
  open("cap.pcapng") | filter("tcp && tcp.dstport == 80") | select(frame, ip.src, ip.dst, info, limit=20)
  open(path="cap.pcapng"); conversations(limit=10) | follow(stream=0, mode="hex")
  open("cap.pcapng") | filter("tcp.flags.rst == 1") | show(frame=3)"##;
    text.to_string()
}

fn filter_syntax_text() -> String {
    let text = r#"Display filter subset (Wireshark-like):
  expr := or ; or := and (("||" | "or") and)* ; and := unary (("&&" | "and") unary)*
  unary := ("!" | "not") unary | primary ; primary := "(" expr ")" | field_name [op operand] | protocol_name
  operand := literal | value_set ; value_set := "{" literal (","? literal)* "}"
  op := "==" | "!=" | "<" | ">" | "<=" | ">=" | "contains" | "matches" | "~" | "in"
  literal := NUMBER | STRING | IP | MAC | true | false
Semantics:
  - bare protocol name (tcp, ip, tls, dns) matches frames containing that layer; bare field matches when present
  - multi-value fields: ==, contains, matches are true if ANY value matches; != requires the field present and NO value equal
  - missing field: comparisons are false (including !=)
  - contains: substring (strings) / byte subsequence (bytes); matches or ~: whole-value anchored regex; in {a,b}: membership
  - IP/MAC literals are normalized before comparison
Examples:
  frame.len > 100
  ip.src == 10.0.0.1 && tcp.dstport == 80
  http.request.uri contains "/index"
  dns.qry.name matches ".*\.example\.com"
  tcp.flags.syn == 1 && !tcp.flags.ack
  frame.number in {1, 2, 5}
  !(arp || icmp)
Field names: inspect("protocols") then inspect("fields:<proto>") (e.g. fields:ip, fields:tcp, fields:http)."#;
    text.to_string()
}

fn protocols_text() -> String {
    PROTOCOLS
        .iter()
        .map(|p| format!("{} - {}", p.abbrev, p.name))
        .collect::<Vec<_>>()
        .join("\n")
}

fn fields_text(proto: &str) -> Result<String, LangError> {
    let def = catalog::protocol(proto).ok_or_else(|| {
        LangError::Argument(format!("unknown topic/protocol: fields:{}", proto))
    })?;
    Ok(format_protocol_fields(def, true))
}

fn format_protocol_fields(def: &ProtocolDef, with_header: bool) -> String {
    let mut lines: Vec<String> = Vec::new();
    if with_header {
        lines.push(format!("{} — {}", def.abbrev, def.name));
    }
    for f in def.fields {
        lines.push(format!("{} ({}) - {}", f.name, f.kind, f.desc));
    }
    lines.join("\n")
}

fn sample_filter_for_field(f: &FieldDef) -> String {
    match f.kind {
        "u64" => format!("{} == 1", f.name),
        "bool" => format!("{} == true", f.name),
        "bytes" => f.name.to_string(),
        _ => format!("{} == \"example\"", f.name),
    }
}

fn sample_filters(def: &ProtocolDef) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    match def.fields.first() {
        Some(f0) => out.push(sample_filter_for_field(f0)),
        None => out.push(def.abbrev.to_string()),
    }
    match (def.fields.get(0), def.fields.get(1)) {
        (Some(f0), Some(f1)) => out.push(format!("{} && {}", f0.name, f1.name)),
        _ => out.push(def.abbrev.to_string()),
    }
    out
}

fn protocol_text(proto: &str) -> Result<String, LangError> {
    let def = catalog::protocol(proto).ok_or_else(|| {
        LangError::Argument(format!("unknown topic/protocol: protocol:{}", proto))
    })?;
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("{} — {}", def.abbrev, def.name));
    lines.push("fields:".to_string());
    for f in def.fields {
        lines.push(format!("  {} ({}) - {}", f.name, f.kind, f.desc));
    }
    lines.push("sample filters:".to_string());
    for s in sample_filters(def) {
        lines.push(format!("  {}", s));
    }
    Ok(lines.join("\n"))
}

fn output_schema_text() -> String {
    let text = r#"Every eval statement returns Output JSON:
  {"command": "<last command name>", "text": "<concise LLM-facing text>", "data": <JSON object>}
Common `data` shapes:
  open / summary: capture summary {frames, bytes, duration_s, protocols:[{name, frames, bytes, pct}], streams, findings_count} (+ invariants_ok, source for open)
  protocols: {protocols:[{name, frames, bytes, pct}]}
  conversations: {rows:[{stream, proto, client, server, packets, bytes, duration_s}], total}
  filter: {matched, total}
  select: {columns, rows:[[..]], matched_total, truncated}
  limit: {selected}
  show: {frame, info, top_protocol, layers:[{protocol, name, fields:[{field, value}]}]}
  follow: {stream, transport, directions:[{label, from, to, bytes, gaps, truncated, content}]}
  findings: {findings:[{severity, category, title, frames, detail}], total}
  annotate: {frame, note}
  export: {path, bytes_written}
  diff: {frames_delta, protocols_added, protocols_removed, findings_delta}
Errors carry {statement (1-based), command, message}."#;
    text.to_string()
}

fn limits_text() -> String {
    [
        "select: rows default 50, max 500; each field value truncated to 200 chars (\"...\" suffix)",
        "conversations: limit default 20",
        "findings: limit default 50",
        "follow: byte limit default 4096; follow text capped at 200 lines",
        "show: text capped at 120 lines; field values truncated to 200 chars",
        "summary/open text: compact, ~2 lines (<= ~250 tokens)",
        "undo history: capped at 32 snapshots (open/filter/limit/annotate are undoable)",
    ]
    .join("\n")
}
