//! Progressive-disclosure `inspect` topics.

use crate::gbnf::PIPE_DSL_GBNF;
use crate::LangError;
use sharkpipe_core::catalog::{self, FieldDef, ProtocolDef, PROTOCOLS};

const TOPICS: &[&str] = &[
    "dsl",
    "filter-syntax",
    "gbnf",
    "protocols",
    "stats",
    "names",
    "schema",
    "ddl",
    "asn1",
    "evidence",
    "output-schema",
    "limits",
    "recipes",
];

pub fn inspect(topic: Option<&str>) -> Result<String, LangError> {
    match topic {
        None | Some("") | Some("topics") => Ok(topics_text()),
        Some("dsl") => Ok(dsl_text()),
        Some("filter-syntax") => Ok(filter_syntax_text()),
        Some("gbnf") => Ok(PIPE_DSL_GBNF.to_string()),
        Some("protocols") => Ok(protocols_text()),
        Some("stats") => Ok(stats_text()),
        Some("names") => Ok(names_text()),
        Some("schema") => Ok(schema_text()),
        Some("ddl") => Ok(ddl_text()),
        Some("asn1") => Ok(asn1_text()),
        Some("evidence") => Ok(evidence_text()),
        Some("output-schema") => Ok(output_schema_text()),
        Some("limits") => Ok(limits_text()),
        Some("recipes") => Ok(recipes_text()),
        Some(t) => {
            if let Some(proto) = t.strip_prefix("fields:") {
                Ok(fields_text(proto)?)
            } else if let Some(proto) = t.strip_prefix("protocol:") {
                Ok(protocol_text(proto)?)
            } else {
                Err(unknown_topic_error(t))
            }
        }
    }
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            cur[j + 1] = (prev[j] + cost)
                .min(prev[j + 1] + 1)
                .min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

fn closest<'a>(name: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let max = if name.chars().count() <= 6 { 2 } else { 3 };
    let mut best: Option<(usize, &'a str)> = None;
    for cand in candidates {
        let d = levenshtein(name, cand);
        if d <= max {
            match best {
                Some((bd, _)) if bd <= d => {}
                _ => best = Some((d, cand)),
            }
        }
    }
    best.map(|(_, c)| c)
}

fn protocol_list() -> String {
    PROTOCOLS
        .iter()
        .map(|p| p.abbrev)
        .collect::<Vec<_>>()
        .join(", ")
}

fn unknown_topic_error(t: &str) -> LangError {
    if t == "fields" || t == "protocol" {
        return LangError::Argument(format!(
            "unknown topic: {}; use {}:<proto> (e.g. {}:ip). Supported protocols: {}",
            t, t, t, protocol_list()
        ));
    }
    match closest(t, TOPICS) {
        Some(sugg) => LangError::Argument(format!(
            "unknown topic: {} (did you mean {}?)",
            t, sugg
        )),
        None => LangError::Argument(format!(
            "unknown topic: {}; run inspect() with no topic to list all topics",
            t
        )),
    }
}

fn topics_text() -> String {
    [
        "dsl - Pipe DSL grammar, commands and examples",
        "filter-syntax - Wireshark-style display filter subset",
        "gbnf - GBNF grammar for constrained decoding",
        "fields:<proto> - field list for a protocol (e.g. fields:ip)",
        "protocol:<proto> - protocol summary and sample filters (e.g. protocol:tcp)",
        "stats - flow/endpoint/timeline metrics (stats, endpoints, timeline)",
        "names - name resolution fields (ip.*.resolved/scope, vendor, services, cert_*)",
        "schema - JSON protocol schema format and define(schema=...)",
        "ddl - DDL v2 extensions (if/switch/length_from/count_from/enum_map/bits/block/tlv_delta)",
        "asn1 - ASN.1 module subset + BER named decoding (LDAP, SNMPv3, Kerberos)",
        "evidence - show ranges/raw and findings evidence",
        "output-schema - shape of the Output JSON returned by eval",
        "limits - row, value and buffer limits",
        "recipes - 10 common analysis recipes (pipe scripts + fields)",
        "protocols - all supported protocol abbreviations",
    ]
    .join("\n")
}

fn dsl_text() -> String {
    let text = r##"Pipe DSL: statements separated by "|", ";" or newline; a trailing separator is allowed; "#" starts a comment to end of line.
Grammar: script := stmt (sep stmt)* ; stmt := IDENT "(" args? ")" ; args := arg ("," arg)* ","? ; arg := IDENT "=" value | value ; value := STRING | NUMBER | BOOL | dotted-IDENT | [values] | -NUMBER ; STRING := "..." or '...' (escapes \\ \" \' \n \t \r \xNN)

Commands:
  open(path, max_frames?, keylog?, tshark?, key?, resolve?, schema?)  load pcap/pcapng; resets filter/annotations; keylog=SSLKEYLOGFILE path (env SSLKEYLOGFILE fallback); key=RSA private key PEM path (or inline PEM) for RSA key exchange; resolve=true enables online PTR reverse DNS (non-deterministic, opt-in); schema=path to a protocol schema JSON (see inspect("schema")); tshark=true uses tshark fallback for unknown protocols; strict=true enforces invariants
  summary()                                        frames, bytes, duration, protocols, streams, findings count (text adds one line per finding)
  protocols()                                      protocol layer table: name frames bytes pct%
  conversations(limit=20)                          flows: stream proto client -> server packets bytes duration
  stats(limit=20)                                  per-flow TCP metrics: packets bytes c2s/s2c retransmissions dup_acks zero_windows rtt_syn/rtt_avg (ms)
  endpoints(limit=20)                              per-address:port stats: packets bytes tx rx
  timeline(bucket=1.0, limit=50)                   frames/bytes per time bucket (bucket = seconds)
  define(schema=<json or .json path>)              register a JSON protocol schema; re-dissects an open capture (see inspect("schema"))
  filter(expr)                                     apply dfilter (quoted string); sets frame selection
  select(fields..., limit=50)                      project fields over selection; pseudo-fields: frame, info
  limit(n)                                         cap selection to first n frames
  show(frame, ranges=false, raw=false, limit=256)  full field tree of one frame; ranges=true adds per-layer [start..end) byte ranges; raw=true adds hex+ASCII dump (limit = max bytes, <=1024)
  follow(stream, mode="ascii"|"hex"|"raw", limit=4096)  reassemble TCP/UDP stream content
  findings(severity?, limit=50, evidence=false)    deterministic findings (severity: medium, low, info); evidence=true adds frame/layer byte range + hex snippet
  annotate(frame, note)                            attach a session note to a frame
  export(format, path, stream?, fields=[..], mode?, limit?)  format: pcapng|stream|json|csv|findings
  diff(path)                                       compare summary/findings with another capture
  budget(n)                                        set session token budget (chars/4 heuristic) for subsequent statement text; budget() clears it
Args may be positional or named; named list syntax: fields=[frame, ip.src, info].

Examples:
  open("cap.pcapng") | filter("tcp && tcp.dstport == 80") | select(frame, ip.src, ip.dst, info, limit=20)
  open(path="cap.pcapng"); conversations(limit=10) | follow(stream=0, mode="hex")
  open("cap.pcapng") | filter("tcp.flags.rst == 1") | show(frame=3, ranges=true, raw=true)
  open("cap.pcapng") | stats(limit=5) | endpoints() | timeline(bucket=0.5)
  open("cap.pcapng") | findings(evidence=true)
  define(schema="myproto.json") | open("cap.pcapng") | filter("myproto.type == 1") | select(frame, myproto.type)

Multi-statement scripts: every top-level statement produces an output, in order
(eval prints all of them; --json returns {"outputs":[...]} for 2+ statements, and
the single Output object unchanged for 1 statement)."##;
    text.to_string()
}

fn filter_syntax_text() -> String {
    let text = r#"Display filter subset (Wireshark-like):
  expr := or ; or := and (("||" | "or") and)* ; and := unary (("&&" | "and") unary)*
  unary := ("!" | "not") unary | primary ; primary := "(" expr ")" | field_expr | protocol_name
  field_expr := value [op operand] ; value := atom (bitop atom)* ; atom := field_name [slice] | func "(" value ")" | literal
  slice := "[" INT "]" | "[" [INT] ":" [INT] "]" ; func := "len" | "upper" | "lower" ; bitop := "&" | "|" | "^"
  operand := literal | value_set | field_name ; value_set := "{" item (","? item)* "}" ; item := literal [".." literal]
  op := "==" | "!=" | "<" | ">" | "<=" | ">=" | "eq" | "ne" | "lt" | "gt" | "le" | "ge" | "contains" | "matches" | "~" | "in"
  literal := NUMBER (dec or 0x hex) | STRING | IP | MAC | true | false
Semantics:
  - bare protocol name (tcp, ip, tls, dns) matches frames containing that layer; bare field matches when present
  - word ops are aliases: eq ==, ne !=, lt <, gt >, le <=, ge >=
  - multi-value fields: ==, contains, matches are true if ANY value matches; != requires the field present and NO value equal
  - missing field: comparisons are false (including !=)
  - contains: substring (strings) / byte subsequence (bytes); matches or ~: regex over the value (non-anchored; case-insensitive by default, prefix (?-i) for case-sensitive); in {a,b}: membership; in {80..443}: inclusive range
  - bitmask: field & 0x02 is truthy when nonzero; & ^ | bind tighter than comparisons ((tcp.flags & 0x12) == 0x12)
  - slices: field[0] first value (or i-th char/byte of a single string/bytes value); field[1:3] slice; negative indices from the end
  - strings support \n \t \r \0 \\ \" \' \xNN escapes (0x hex integer literals e.g. 0x0800)
  - functions: len(x) chars/bytes, upper(x), lower(x)
  - fields registered via define(schema=...) or open(schema=...) are accepted (compile_with_extra_fields)
  - IP/MAC literals are normalized before comparison
Examples:
  frame.len > 100
  ip.src == 10.0.0.1 && tcp.dstport eq 80
  http.request.uri contains "/index"
  dns.qry.name matches ".*\.example\.com"
  tcp.flags & 0x02 && !(tcp.flags & 0x10)
  tcp.port in {80, 443, 8000..8100}
  http.request.method[0] == "GET" && len(http.host) gt 3
  lower(http.host) contains "example"
  frame.number in {1, 2, 5}
  !(arp || icmp)
Field names: inspect("protocols") then inspect("fields:<proto>") (e.g. fields:ip, fields:tcp, fields:http)."#;
    text.to_string()
}

fn stats_text() -> String {
    let text = r#"Flow / endpoint / timeline statistics (deterministic, computed over the whole capture):
  stats(limit=20)  -> data {rows:[FlowMetrics], total}
    FlowMetrics: stream, proto (tcp|udp), client, server, packets, bytes, duration (s),
      bytes_c2s, bytes_s2c, retransmissions (tcp.analysis.retransmission count),
      dup_acks (tcp.analysis.duplicate_ack count), zero_windows (tcp.analysis.zero_window count),
      rtt_syn (SYN -> SYN-ACK handshake latency in seconds; null when either is missing),
      rtt_avg (mean tcp.analysis.ack_rtt in seconds; null when no ACK RTT was measured)
    Text prints rtt_syn/rtt_avg in milliseconds. Sorted by stream.
  endpoints(limit=20)  -> data {rows:[EndpointStat], total}
    EndpointStat: addr, port, packets, bytes (tx+rx), tx_bytes, rx_bytes
    Keyed by (proto, addr, port); sorted by bytes descending.
  timeline(bucket=1.0, limit=50)  -> data {bucket, rows:[{start_sec, frames, bytes}], total}
    start_sec is relative to the first frame (bucket_index * bucket); fixed-width buckets,
    bucket must be > 0. Only buckets up to the last frame are emitted.

Prerequisite fields: frame.time_relative, frame.time_delta, tcp.analysis.* (see inspect("fields:frame") / fields:tcp).
Example: open("cap.pcapng") | stats(limit=5) | endpoints(limit=10) | timeline(bucket=0.5)"#;
    text.to_string()
}

fn names_text() -> String {
    let text = r#"Name and context resolution (post-pass annotations added to existing layers):
  ip.src.resolved, ip.dst.resolved  - hostname when known: in-capture DNS A answers (deterministic)
      or online PTR reverse DNS only when open(..., resolve=true) (non-deterministic, opt-in, cached)
  ip.src.scope, ip.dst.scope, ipv6.src.scope, ipv6.dst.scope - address class:
      private, loopback, link_local, multicast, broadcast, global, reserved
  eth.src.vendor, eth.dst.vendor - MAC OUI vendor name (embedded table)
  tcp.srcport.service, tcp.dstport.service, udp.srcport.service, udp.dstport.service - well-known port service name
  TLS certificate fields (from X.509 certificates in handshakes):
      tls.handshake.cert_subject, tls.handshake.cert_san (comma-separated), tls.handshake.cert_issuer,
      tls.handshake.cert_not_before, tls.handshake.cert_not_after
Notes:
  - resolve defaults to false: offline captures are deterministic unless you pass resolve=true
  - open(..., key="privkey.pem") enables RSA key-exchange TLS decryption; keylog= is the SSLKEYLOGFILE path
  - fields are appended to the existing frame/eth/ip/ipv6/tcp/udp/tls layers, so filter/select work on them
Examples:
  filter("ip.dst.resolved contains \"example\"") | select(frame, ip.dst, ip.dst.resolved)
  filter("tcp.dstport.service == \"https\"") | select(frame, tcp.dstport, tcp.dstport.service)
  filter("eth.src.vendor contains \"Intel\"")
  filter("tls.handshake.cert_subject contains \"example\"") | select(frame, tls.handshake.cert_subject, tls.handshake.cert_not_after)"#;
    text.to_string()
}

fn schema_text() -> String {
    let text = r#"Schema-driven protocol definitions for unknown (`data`) payloads:
  define(schema=<json string or path to .json>)    register a schema (re-dissects an open capture)
  open(path, schema=<path to .json>)               use a schema for this capture only
  Defined field names + the protocol name become valid in filter(...) and select(...).
JSON format (all keys optional except name/fields):
  {
    "name": "myproto",                  // lowercase protocol name [a-z][a-z0-9_]*
    "label": "My Protocol",
    "match": {                          // conditions are ANDed; applied to frames whose top protocol is data
      "ports": [9999],                  // src or dst port
      "proto": "udp",                   // "tcp" | "udp" | "any"
      "magic": "deadbeef"               // hex bytes the payload must start with
    },
    "fields": [
      {"name": "myproto.type", "label": "Type", "offset": 0, "size": 2,
       "endian": "big", "type": "u16"},
      {"name": "myproto.id", "offset": 2, "size": 2, "endian": "little", "type": "u16"},
      {"name": "myproto.flags", "offset": 4, "size": 1, "type": "u8", "mask": "0x0f"},
      {"name": "myproto.mac", "offset": 5, "size": 6, "type": "mac"},
      {"name": "myproto.name", "offset": 11, "type": "cstring"},
      {"name": "myproto.body", "offset": 16, "type": "rest"}
    ]
  }
Field types: u8/u16/u32/u64, i8/i16/i32/i64, ipv4, ipv6, mac, ascii/utf8, hex, bytes, cstring, rest,
  pstring8/pstring16 (length-prefixed string), tlv (tlv_type_size, tlv_len_size, tlv_value_type, tlv_type_map).
  Optional: endian (big default / little), mask (hex, integer types), count (repeat fixed-size field).
Matching frames get a `myproto` layer with the decoded fields; the original `data` layer is replaced.
Field names must start with "<name>." and use lowercase letters, digits, '_' or '.'.
Example: define(schema="{\"name\":\"myproto\",\"match\":{\"ports\":[9999],\"proto\":\"udp\"},\"fields\":[{\"name\":\"myproto.type\",\"offset\":0,\"size\":2,\"type\":\"u16\"}]}")
         | open("cap.pcapng") | filter("myproto.type == 1") | select(frame, myproto.type)
Note: define(...) before open applies to that open; define(...) with a capture already open re-dissects
its raw frames and re-applies the current filter. The schema and the re-dissected capture are both
snapshotted: revert them with the session-level undo (MCP tx tool action="undo", or Session::tx("undo")
from embedding code) — undo is not a DSL command and cannot be called inside a pipe script."#;
    text.to_string()
}

fn ddl_text() -> String {
    let text = r#"DDL v2 — protocol description language (backward compatible with the v1 schema format above).
Additional optional keys on schema fields:
  "if": {"field": "<earlier field>", "op": "eq"|"ne"|"exists", "value": <number|string|bool>}
      emit/consume the field only when the condition holds against an earlier decoded field.
  "type": "switch", "switch_on": "<earlier field>", "cases": {"<value>": {"fields": [...]}},
      optional "default": {"fields": [...]}
      value dispatch: decode the matching case's nested field list; nested offsets are relative
      to the block start (a missing offset continues the cursor).
  "length_from": "<earlier field>"   size from an earlier numeric field (bytes/ascii/utf8/hex)
  "count_from": "<earlier field>"    repeat count from an earlier numeric field (fixed-size arrays)
  "enum_map": {"0": "Label", ...}    integer fields: numeric value kept, display becomes the label
  "bits": [{"name": "flag", "lsb": 0, "len": 1}, ...]
      integer bitfields: emits additional fields "<field.name>.<bitname>"
  "type": "block", "fields": [...]   nested composite block decoded at the current offset
  "shift": <n>                       integer fields: right-shift after mask (extract nibbles/bit groups)
  "type": "tlv_delta"                CoAP-style 4-bit delta/length option stream with 13/14 extension
      bytes and a 0xFF payload marker; keys: value_field, value_type, payload_field?, payload_type?
Bounds: length_from/count_from honour the same caps as size/count (65535 / 1024); truncated input
stops gracefully. Built-in examples: schemas/coap.json (UDP 5683 CoAP), schemas/example_ddl_v2.json.
Usage: define(schema="schemas/coap.json") | open("cap.pcapng") | filter("coap.code == 1")"#;
    text.to_string()
}

fn asn1_text() -> String {
    let text = r#"ASN.1 module subset + BER named decoding:
  Supported: -- comments; module header (`X DEFINITIONS IMPLICIT TAGS ::= BEGIN ... END`) or bare
    assignments; SEQUENCE / SET / CHOICE; SEQUENCE OF / SET OF; INTEGER, BOOLEAN, OCTET STRING,
    OBJECT IDENTIFIER, ENUMERATED, BIT STRING, NULL; OPTIONAL / DEFAULT; type references;
    [APPLICATION n] / [CONTEXT n] / [n] with EXPLICIT/IMPLICIT tagging. Constraints are skipped;
    IMPORTS/EXPORTS and value assignments are ignored. Decoding caps: list 256, depth 16.
  Protocols driven by it:
    ldap      (TCP 389,  ldap.*)   message_id/protocol_op/result_code/name/base_object/version
    snmp v3   (UDP 161/162)        snmp.msg_id/msg_max_size/msg_flags/msg_security_model/
                                   msg_user_name/msg_auth_params/msg_priv_params (encrypted PDU → Note)
    kerberos  (UDP/TCP 88, kerberos.*) msg_type/realm/cname/sname/error_code
  Fields: inspect("fields:ldap"), inspect("fields:snmp"), inspect("fields:kerberos")."#;
    text.to_string()
}

fn evidence_text() -> String {
    let text = r#"Evidence provenance:
  show(frame, ranges=true, raw=true, limit=256)
    - default show(frame) output is unchanged (field tree only)
    - ranges=true adds a "layers:" block listing every layer as
        #index protocol [start..end) len=N (reassembled)
      (indices are 0-based layer positions; reassembled stream layers have range [0..0) and no frame bytes)
      and per-layer {index, range:[start,end], reassembled} in data.layers
    - raw=true appends a hex+ASCII dump of the frame's captured bytes (16 bytes per row, offset column, |ascii|),
      truncated to limit bytes (default 256, max 1024); data.raw = {hex, bytes, total_bytes, truncated}
  findings(severity?, limit=50, evidence=true)
    - default findings(...) output is unchanged
    - evidence=true appends one "  evidence: frame N proto [start..end) len=L hex=... ascii=\"...\"" line per finding
      (first referenced frame, the layer matching the finding category, up to 64 bytes of that layer's bytes)
      and data.findings[i].evidence = {frame, layer_index, protocol, start, end, length, snippet_bytes, truncated, hex, ascii}
Examples:
  open("cap.pcapng") | show(frame=2, ranges=true)
  open("cap.pcapng") | show(frame=2, raw=true, limit=128)
  open("cap.pcapng") | findings(severity="medium", evidence=true)"#;
    text.to_string()
}

fn protocols_text() -> String {
    PROTOCOLS
        .iter()
        .map(|p| format!("{} - {}", p.abbrev, p.name))
        .collect::<Vec<_>>()
        .join("\n")
}

fn unknown_protocol_error(kind: &str, proto: &str) -> LangError {
    let abbrs: Vec<&str> = PROTOCOLS.iter().map(|p| p.abbrev).collect();
    match closest(proto, &abbrs) {
        Some(sugg) => LangError::Argument(format!(
            "unknown topic/protocol: {}:{} (did you mean {}:{}?)",
            kind, proto, kind, sugg
        )),
        None => LangError::Argument(format!(
            "unknown topic/protocol: {}:{}; run inspect(\"protocols\") for supported protocols: {}",
            kind,
            proto,
            protocol_list()
        )),
    }
}

fn fields_text(proto: &str) -> Result<String, LangError> {
    let def = catalog::protocol(proto)
        .ok_or_else(|| unknown_protocol_error("fields", proto))?;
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
    let def = catalog::protocol(proto)
        .ok_or_else(|| unknown_protocol_error("protocol", proto))?;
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
Multi-statement scripts: eval prints every statement's text in order (single statement unchanged);
--json returns the single Output data object unchanged for 1 statement, and
{"outputs": [Output, Output, ...]} (command "multi") for 2+ statements.
MCP eval tool: content[0].text carries the text; structuredContent carries the Output JSON
({"command", "text", "data"} for one statement, or {"command": "multi", "text", "data": {"outputs": [...]}}).
Common `data` shapes:
  open / summary: capture summary {frames, bytes, duration_s, protocols:[{name, frames, bytes, pct}], streams, findings_count} (+ invariants_ok, source for open)
  protocols: {protocols:[{name, frames, bytes, pct}]}
  conversations: {rows:[{stream, proto, client, server, packets, bytes, duration_s}], total}
  stats: {rows:[{stream, proto, client, server, packets, bytes, duration, bytes_c2s, bytes_s2c, retransmissions, dup_acks, zero_windows, rtt_syn, rtt_avg}], total}
  endpoints: {rows:[{addr, port, packets, bytes, tx_bytes, rx_bytes}], total}
  timeline: {bucket, rows:[{start_sec, frames, bytes}], total}
  define: {name, fields, schemas, redissected, selected}
  filter: {matched, total}
  select: {columns, rows:[[..]], matched_total, truncated}
  limit: {selected}
  show: {frame, info, top_protocol, layers:[{protocol, name, fields:[{field, value}]}]}
    + with ranges=true layers gain {index, range:[start, end], reassembled}
    + with raw=true data gains {raw: {hex, bytes, total_bytes, truncated}}
  follow: {stream, transport, directions:[{label, from, to, bytes, gaps, truncated, content}]}
  findings: {findings:[{severity, category, title, frames, detail}], total}
    + with evidence=true each finding gains {evidence: {frame, layer_index, protocol, start, end, length, snippet_bytes, truncated, hex, ascii}}
  annotate: {frame, note}
  export: {path, bytes_written}
  diff: {frames_delta, protocols_added, protocols_removed, findings_delta}
  budget: {max_tokens} (null after budget() clears it)
Token budget: when a DSL budget(n) truncates a statement's text, the text carries
"\n[truncated: X of Y chars; raise --max-tokens or narrow with filter/select]" and (if data is a JSON object) data gains "truncated": true.
data itself is never truncated; for multi-statement scripts each truncated statement's own data gets the flag
(under data.outputs[i].data.truncated).
Errors carry {statement (1-based), command, message}."#;
    text.to_string()
}

fn limits_text() -> String {
    [
        "select: rows default 50, max 500; each field value truncated to 200 chars (\"...\" suffix); unknown fields error with suggestions",
        "conversations: limit default 20",
        "stats: limit default 20",
        "endpoints: limit default 20",
        "timeline: limit default 50; bucket default 1.0 seconds (must be > 0)",
        "findings: limit default 50; evidence snippet up to 64 bytes of the finding's layer",
        "follow: byte limit default 4096; follow text capped at 200 lines",
        "show: text capped at 120 lines; field values truncated to 200 chars; raw dump default 256 bytes, max 1024",
        "summary/open text: compact (~2 lines); summary adds one line per finding (up to 8, titles <= 60 chars, frames <= 8 listed)",
        "define: one schema per call; schemas accumulate until tx reset (not cleared by open)",
        "undo history: capped at 32 snapshots (open/filter/limit/annotate/define/budget are undoable via session tx, not a DSL command)",
        "prefilter: open(...)+filter(l2-l4 fields) skips the stream post-pass; the next command that needs app layers lazily re-dissects from raw frames",
        "token budget (--max-tokens N): token estimate = ceil(chars/4) (chars, not bytes); text output is truncated deterministically by keeping the largest char prefix plus the marker \"\\n[truncated: X of Y chars; raise --max-tokens or narrow with filter/select]\" (X kept chars, Y original chars) such that the final estimate <= N; cuts are on char boundaries (CJK/emoji safe); if even the marker cannot fit N the CLI exits 1 with an error",
        "token budget scope: --max-tokens applies to text output of summary/list/eval/inspect (the trailing newline printed by the CLI is outside the budget); structured data (--json / data) is never truncated",
        "DSL budget(n): sets a session token budget applied to the text of all subsequent statement outputs (budget(n)'s own confirmation uses the previous budget); budget() with no argument clears it; budget(0) or negative is an argument error; when a statement's text is truncated and its data is a JSON object, data.truncated=true is added (data itself is not truncated)",
    ]
    .join("\n")
}

fn recipes_text() -> String {
    let text = r#"Common analysis recipes (pipe scripts; each line is a complete script):

1. Top DNS queried names
   open("cap.pcapng") | filter("dns.flags.response == 0") | select(frame, dns.qry.name, dns.qry.type, limit=20)
   fields: dns.flags.response, dns.qry.name, dns.qry.type

2. TLS SNI / JA3 inventory
   open("cap.pcapng") | filter("tls.handshake.type == 1") | select(frame, ip.src, tls.handshake.extensions_server_name, tls.handshake.ja3)
   fields: tls.handshake.type, tls.handshake.extensions_server_name, tls.handshake.ja3

3. HTTP cleartext credentials
   open("cap.pcapng") | filter("http.authorization") | select(frame, http.host, http.request.uri, http.authorization, limit=20)
   fields: http.authorization, http.host, http.request.uri (also finding http_basic_auth)

4. TCP retransmission hotspots
   open("cap.pcapng") | stats(limit=20)
   fields: stats rows retransmissions/dup_acks/zero_windows; filter("tcp.analysis.retransmission == true")

5. Reassemble an HTTP conversation
   open("cap.pcapng") | conversations(limit=20) | follow(stream=0, mode="ascii", limit=4096)
   fields: conversations stream/proto/client/server; follow(stream, mode="ascii"|"hex"|"raw")

6. Decrypt TLS with a keylog (or RSA key)
   open("cap.pcapng", keylog="sslkeylog.txt") | filter("http") | select(frame, http.request.method, http.host, http.request.uri)
   fields: http.request.method, http.host, http.request.uri; use key="server.pem" for RSA key exchange

7. Timeline of a capture
   open("cap.pcapng") | timeline(bucket=1.0, limit=60)
   fields: timeline rows start_sec/frames/bytes; bucket = seconds

8. Teach an unknown protocol with a DDL schema
   define(schema="schemas/coap.json") | open("cap.pcapng") | filter("coap") | select(frame, coap.code, coap.message_id)
   fields: coap.code, coap.message_id; see inspect("schema") and inspect("ddl")

9. Compare two captures with diff()
   open("a.pcapng") | diff("b.pcapng")
   fields: frames_delta, protocols_added, protocols_removed, findings_delta

10. Audit findings with evidence
   open("cap.pcapng") | findings(severity="medium", evidence=true)
   fields: severity, category, title, frames, evidence (frame/protocol/start/end/hex); drill into show(frame=1, ranges=true, raw=true)"#;
    text.to_string()
}
