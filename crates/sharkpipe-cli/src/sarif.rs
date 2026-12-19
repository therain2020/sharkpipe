//! SARIF 2.1.0 output and CI fail-on exit codes (v0.6 M38).
//!
//! Exit-code contract for `sharkpipe summary FILE --format … --fail-on-*`:
//! - `0` — no gate matched (also: no gate given)
//! - `2` — at least one finding matched `--fail-on-severity` / `--fail-on`
//! - `1` — configuration/usage error (bad `--format`, bad severity, bad
//!         category, unreadable capture)
//!
//! Output stays on stdout in the requested format; human diagnostics go to
//! stderr. The SARIF document is deterministic (no timestamps, stable order).

use serde_json::{json, Value};
use sharkpipe_core::{Capture, CaptureOptions};
use sharkpipe_lang::Session;

/// No gate matched (or no gate was configured).
const EXIT_OK: i32 = 0;
/// Configuration / usage error or capture open failure.
const EXIT_CONFIG: i32 = 1;
/// At least one finding matched a `--fail-on-*` gate.
const EXIT_FINDINGS: i32 = 2;

/// Every finding category `detect_findings()` (sharkpipe-core/src/findings.rs)
/// can emit, in detection order, with its title and default severity.
/// Keep in sync with findings.rs; the SARIF tests guard the count (16) and
/// that every result's ruleId resolves to a rule.
const RULES: &[(&str, &str, &str)] = &[
    ("tcp_retransmission", "TCP retransmission detected", "low"),
    ("tcp_dup_ack", "TCP duplicate ACKs", "low"),
    ("tcp_out_of_order", "TCP out-of-order segments", "low"),
    ("tcp_zero_window", "TCP zero window advertised", "medium"),
    ("tcp_rst", "TCP connection reset (RST)", "info"),
    ("dns_nxdomain", "DNS NXDOMAIN responses", "info"),
    ("dns_servfail", "DNS SERVFAIL responses", "low"),
    (
        "tls_deprecated_version",
        "TLS handshake with deprecated version (<= TLS 1.1)",
        "low",
    ),
    ("tls_no_sni", "TLS ClientHello on port 443 without SNI", "low"),
    ("http_cleartext", "Unencrypted HTTP traffic", "info"),
    ("smtp_cleartext", "Cleartext SMTP traffic", "info"),
    ("mqtt_cleartext", "Cleartext MQTT traffic", "info"),
    (
        "http_basic_auth",
        "HTTP Basic authorization header in cleartext",
        "low",
    ),
    ("icmp_unreachable", "ICMP destination unreachable", "info"),
    ("checksum_bad", "Bad checksum detected", "low"),
    ("truncated_capture", "Truncated frames in capture", "info"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Text,
    Json,
    Sarif,
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {}", msg);
    std::process::exit(EXIT_CONFIG);
}

fn valid_categories() -> String {
    RULES
        .iter()
        .map(|(id, _, _)| *id)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse `--format`: text, json, sarif (case-insensitive). Default is text
/// (the CI path is only entered when a format or fail-on flag was given).
fn parse_format(fmt: Option<&str>) -> Format {
    match fmt {
        None => Format::Text,
        Some(s) => match s.trim().to_ascii_lowercase().as_str() {
            "text" => Format::Text,
            "json" => Format::Json,
            "sarif" => Format::Sarif,
            other => fail(&format!(
                "unsupported --format '{}': expected one of text, json, sarif",
                other
            )),
        },
    }
}

/// Severity ladder used by findings: info < low < medium < high.
/// (`high` is reserved: no current rule emits it, but gate and SARIF levels
/// accept it so new rules do not need a CLI change.)
fn severity_rank(s: &str) -> Option<u8> {
    match s.trim().to_ascii_lowercase().as_str() {
        "info" => Some(0),
        "low" => Some(1),
        "medium" => Some(2),
        "high" => Some(3),
        _ => None,
    }
}

fn parse_fail_on_severity(spec: &str) -> u8 {
    match severity_rank(spec) {
        Some(r) => r,
        None => fail(&format!(
            "invalid --fail-on-severity '{}': expected one of info, low, medium, high",
            spec.trim()
        )),
    }
}

fn parse_fail_on(spec: &str) -> Vec<String> {
    let mut cats: Vec<String> = Vec::new();
    for part in spec.split(',') {
        let p = part.trim().to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if !RULES.iter().any(|(id, _, _)| *id == p) {
            fail(&format!(
                "unknown --fail-on category '{}'; valid categories: {}",
                p,
                valid_categories()
            ));
        }
        if !cats.contains(&p) {
            cats.push(p);
        }
    }
    if cats.is_empty() {
        fail(&format!(
            "--fail-on requires at least one category; valid categories: {}",
            valid_categories()
        ));
    }
    cats
}

/// SARIF level mapping: high → error, medium → warning, low/info → note.
fn sarif_level(severity: &str) -> &'static str {
    match severity.trim().to_ascii_lowercase().as_str() {
        "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

/// Escape a string so it can be embedded inside a double-quoted Pipe DSL
/// string literal (same logic as main.rs `escape_script_string`).
fn escape_script_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// Load a capture the way the other direct-capture CLI paths do
/// (`run_tshark`): `--key` PEM plus the SSLKEYLOGFILE env fallback.
fn load_capture(file: &str, key: Option<&str>) -> Capture {
    let mut options = CaptureOptions::default();
    options.key = key.map(str::to_string);
    if let Ok(kp) = std::env::var("SSLKEYLOGFILE") {
        if let Ok(content) = std::fs::read_to_string(&kp) {
            options.keylog = Some(content);
        }
    }
    match Capture::from_file_with_options(file, &options) {
        Ok(c) => c,
        Err(e) => fail(&format!("failed to open '{}': {}", file, e)),
    }
}

/// Run the normal `summary` path for text/json so output stays byte-identical
/// to `sharkpipe summary FILE [--json]`.
fn summary_output(file: &str, key: Option<&str>) -> sharkpipe_lang::Output {
    let mut session = Session::new();
    if let Some(k) = key {
        session.set_default_key(Some(k.to_string()));
    }
    let src = format!("open(\"{}\") | summary()", escape_script_string(file));
    match session.eval(&src, false) {
        Ok(out) => out,
        Err(e) => fail(&e.to_string()),
    }
}

fn sarif_document(file: &str, capture: &Capture) -> Value {
    let rules: Vec<Value> = RULES
        .iter()
        .map(|(id, title, sev)| {
            json!({
                "id": *id,
                "name": *id,
                "shortDescription": { "text": *title },
                "defaultConfiguration": { "level": sarif_level(sev) },
            })
        })
        .collect();
    let results: Vec<Value> = capture
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.category,
                "level": sarif_level(&f.severity),
                "message": { "text": format!("{}: {}", f.title, f.detail) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": file }
                    }
                }],
                "properties": {
                    "severity": f.severity.to_ascii_lowercase(),
                    "frames": f.frames,
                },
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "sharkpipe",
                    "informationUri": "https://github.com/therain2020/sharkpipe",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules,
                }
            },
            "results": results,
        }]
    })
}

fn matches_gate(
    capture: &Capture,
    sev_threshold: Option<u8>,
    fail_cats: Option<&[String]>,
) -> bool {
    capture.findings.iter().any(|f| {
        let sev_hit = sev_threshold
            .map(|thr| severity_rank(&f.severity).unwrap_or(0) >= thr)
            .unwrap_or(false);
        let cat_hit = fail_cats
            .map(|cats| cats.iter().any(|c| c.eq_ignore_ascii_case(&f.category)))
            .unwrap_or(false);
        sev_hit || cat_hit
    })
}

/// Handle `sharkpipe summary FILE --format … --fail-on-*` (CI mode).
pub fn run_summary_ci(
    file: &str,
    format: Option<&str>,
    fail_on_severity: Option<&str>,
    fail_on: Option<&str>,
    key: Option<&str>,
) {
    // Validate every flag before touching the capture (exit 1 = config error).
    let format = parse_format(format);
    let sev_threshold = fail_on_severity.map(parse_fail_on_severity);
    let fail_cats = fail_on.map(parse_fail_on);
    let has_gate = sev_threshold.is_some() || fail_cats.is_some();

    let matched = match format {
        Format::Sarif => {
            let capture = load_capture(file, key);
            let doc = sarif_document(file, &capture);
            match serde_json::to_string_pretty(&doc) {
                Ok(s) => println!("{}", s),
                Err(e) => fail(&format!("failed to serialize SARIF: {}", e)),
            }
            matches_gate(&capture, sev_threshold, fail_cats.as_deref())
        }
        Format::Text | Format::Json => {
            let out = summary_output(file, key);
            match format {
                Format::Json => match serde_json::to_string_pretty(&out.data) {
                    Ok(s) => println!("{}", s),
                    Err(e) => fail(&format!("failed to serialize output data: {}", e)),
                },
                _ => println!("{}", out.text),
            }
            if has_gate {
                let capture = load_capture(file, key);
                matches_gate(&capture, sev_threshold, fail_cats.as_deref())
            } else {
                false
            }
        }
    };

    // Output is already flushed (stdout is line-buffered): apply the exit code.
    std::process::exit(if matched { EXIT_FINDINGS } else { EXIT_OK });
}
