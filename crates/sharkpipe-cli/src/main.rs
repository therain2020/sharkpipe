//! sharkpipe CLI — eval / inspect / summary / list / tshark / mcp.

mod sarif;

use clap::{CommandFactory, Parser, Subcommand};
use sharkpipe_core::{Capture, CompiledFilter, Packet};
use sharkpipe_lang::{Output, Session};
use std::io::{Read, Write};
use std::path::Path;

#[derive(Parser)]
#[command(name = "sharkpipe", version, about = "AI-native headless packet analyzer")]
struct Cli {
    /// SSLKEYLOGFILE used to decrypt TLS streams
    #[arg(long = "keylog", global = true, value_name = "FILE")]
    keylog: Option<String>,
    /// RSA private key PEM used to decrypt RSA key-exchange TLS streams
    #[arg(long = "key", global = true, value_name = "PEM")]
    key: Option<String>,
    /// Cap text output to roughly N tokens (chars/4 heuristic, deterministic truncation)
    #[arg(long = "max-tokens", global = true, value_name = "N")]
    max_tokens: Option<usize>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Evaluate a sharkpipe pipe script
    Eval {
        /// Pipe script (use '-' to read from stdin)
        script: Option<String>,
        /// Pipe script
        #[arg(short = 'e', long = "script", value_name = "SCRIPT")]
        expr: Option<String>,
        /// Read the script from stdin
        #[arg(long)]
        stdin: bool,
        /// Fail on invariant violations
        #[arg(long)]
        strict: bool,
        /// Print structured JSON data instead of text
        #[arg(long)]
        json: bool,
    },
    /// Show progressive documentation on a topic (no topic lists all topics)
    Inspect {
        /// Topic: dsl, filter-syntax, gbnf, protocols, fields:<proto>, ...
        topic: Option<String>,
    },
    /// Open a capture and print its summary
    Summary {
        /// Capture file (pcap or pcapng)
        file: String,
        /// Print structured JSON data instead of text
        #[arg(long)]
        json: bool,
        /// Output format: text (default), json, or sarif (CI mode; M38)
        #[arg(long, value_name = "FORMAT")]
        format: Option<String>,
        /// Exit 2 if any finding has this severity or higher: info, low, medium (CI mode; M38)
        #[arg(long, value_name = "SEV")]
        fail_on_severity: Option<String>,
        /// Exit 2 if any of these comma-separated finding categories match (CI mode; M38)
        #[arg(long, value_name = "CATS")]
        fail_on: Option<String>,
    },
    /// List frames from a capture
    List {
        /// Capture file (pcap or pcapng)
        file: String,
        /// Display filter expression
        #[arg(long)]
        filter: Option<String>,
        /// Comma-separated field list (default: frame, frame.protocols, info)
        #[arg(long)]
        fields: Option<String>,
        /// Maximum number of rows
        #[arg(long, default_value_t = 50)]
        limit: u32,
        /// Print structured JSON data instead of text
        #[arg(long)]
        json: bool,
    },
    /// tshark-compatible capture inspection (display filter + field extraction)
    #[command(after_long_help = "Without -T each line is: frame.number<TAB>frame.protocols<TAB>info.\nWith -T fields each line holds the -e fields joined by tabs; multi-valued fields\nare joined by ',' and absent fields print an empty column. With -T fields and no\n-e, frame.number is printed.")]
    Tshark {
        /// Capture file (pcap or pcapng)
        #[arg(short = 'r', value_name = "FILE")]
        read: String,
        /// Display filter expression (Wireshark dfilter syntax)
        #[arg(short = 'Y', value_name = "EXPR")]
        filter: Option<String>,
        /// Output format; only `fields` is supported
        #[arg(short = 'T', value_name = "FORMAT")]
        format: Option<String>,
        /// Field to print (repeatable; used with -T fields)
        #[arg(short = 'e', value_name = "FIELD")]
        fields: Vec<String>,
        /// Maximum number of frames to print
        #[arg(short = 'c', value_name = "N")]
        count: Option<u32>,
        /// Accepted for compatibility (capture is already deterministic; no online name resolution)
        #[arg(short = 'n')]
        no_resolve: bool,
    },
    /// Run the MCP server over stdio
    #[command(after_help = "Use `sharkpipe mcp --print-config` to print a ready-to-paste mcpServers JSON block (absolute executable path + args [\"mcp\"]) for MCP clients.")]
    Mcp {
        /// Print a ready-to-paste MCP client config JSON block and exit
        #[arg(long)]
        print_config: bool,
    },
    /// List capture devices or capture live traffic to a pcapng file
    #[command(after_long_help = "With rotation options (--rotate-size / --rotate-seconds / --ring) output files are numbered next to --out: cap.pcapng -> cap-00001.pcapng, cap-00002.pcapng, ...")]
    Live {
        /// Capture device name or index (omit to list devices)
        #[arg(long)]
        iface: Option<String>,
        /// Stop after this many packets
        #[arg(long)]
        count: Option<u32>,
        /// Stop after this many seconds
        #[arg(long)]
        seconds: Option<u64>,
        /// Output pcapng path
        #[arg(long, default_value = "live.pcapng")]
        out: String,
        /// Print a summary of the captured file
        #[arg(long)]
        summary: bool,
        /// BPF capture filter (e.g. "tcp port 443")
        #[arg(long, value_name = "BPF")]
        filter: Option<String>,
        /// Rotate to a new numbered file when the current file reaches this size (bytes, or K/M suffix = KiB/MiB)
        #[arg(long, value_name = "SIZE")]
        rotate_size: Option<String>,
        /// Rotate to a new numbered file after this many seconds
        #[arg(long, visible_alias = "rotate-duration", value_name = "SECONDS")]
        rotate_seconds: Option<u64>,
        /// Keep at most N rotated files, deleting the oldest files created by this run
        #[arg(long, value_name = "N")]
        ring: Option<usize>,
    },
}

/// Parse a `--rotate-size` value: plain integer bytes, or a `K` / `M` suffix
/// meaning KiB / MiB (also accepts `KB`/`KiB`/`MB`/`MiB`, case-insensitive).
fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty size".to_string());
    }
    let lower = t.to_ascii_lowercase();
    let (num, mult): (&str, u64) = if let Some(p) = lower.strip_suffix("mib").or_else(|| lower.strip_suffix("mb")).or_else(|| lower.strip_suffix("m")) {
        (p, 1024 * 1024)
    } else if let Some(p) = lower.strip_suffix("kib").or_else(|| lower.strip_suffix("kb")).or_else(|| lower.strip_suffix("k")) {
        (p, 1024)
    } else if let Some(p) = lower.strip_suffix('b') {
        (p, 1)
    } else {
        (lower.as_str(), 1)
    };
    let num = num.trim();
    if num.is_empty() {
        return Err(format!("missing number in '{}'", s));
    }
    let v: u64 = num
        .parse()
        .map_err(|_| format!("expected bytes or <n>K / <n>M, got '{}'", s))?;
    match v.checked_mul(mult) {
        Some(v) if v > 0 => Ok(v),
        _ => Err(format!("size must be at least 1 byte, got '{}'", s)),
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {}", msg);
    std::process::exit(1);
}

fn print_output(out: &Output, json: bool, max_tokens: Option<usize>) {
    if json {
        match serde_json::to_string_pretty(&out.data) {
            Ok(s) => println!("{}", s),
            Err(e) => fail(&format!("failed to serialize output data: {}", e)),
        }
    } else {
        match sharkpipe_lang::budget::apply_budget(&out.text, max_tokens) {
            Ok((text, _truncated)) => println!("{}", text),
            Err(e) => fail(&e),
        }
    }
}

fn session_with_key(key: Option<&str>) -> Session {
    let mut session = Session::new();
    if let Some(k) = key {
        session.set_default_key(Some(k.to_string()));
    }
    session
}

/// Evaluate a script and print every top-level statement's output in order
/// (single-statement output is byte-identical to the old behavior).
fn eval_script(src: &str, strict: bool, json: bool, key: Option<&str>, max_tokens: Option<usize>) {
    let mut session = session_with_key(key);
    match session.eval_all(src, strict) {
        Ok(outputs) => {
            let out = sharkpipe_lang::combine_outputs(&outputs);
            print_output(&out, json, max_tokens);
        }
        Err(e) => fail(&e.to_string()),
    }
}

/// Evaluate an internally built script (`summary`, `list`, `live --summary`)
/// and print only the final command's output, as before.
fn eval_script_last(src: &str, strict: bool, json: bool, key: Option<&str>, max_tokens: Option<usize>) {
    let mut session = session_with_key(key);
    match session.eval(src, strict) {
        Ok(out) => print_output(&out, json, max_tokens),
        Err(e) => fail(&e.to_string()),
    }
}

/// Escape a string so it can be embedded inside a double-quoted Pipe DSL string literal.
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

/// Extract one `-e` field column for a frame. Multi-valued fields join their
/// values with `,` (tshark default); absent/unknown fields yield an empty
/// string. `info` is accepted as a pseudo-field for the frame's summary line.
fn field_column(pkt: &Packet, name: &str) -> String {
    if name == "info" {
        return pkt.info.clone();
    }
    let vals: Vec<&str> = pkt.fields(name).map(|f| f.display.as_str()).collect();
    vals.join(",")
}

/// tshark-compatible subcommand: display-filtered frame listing / field
/// extraction over a capture, without invoking the real tshark.
fn run_tshark(
    read: &str,
    filter: Option<&str>,
    format: Option<&str>,
    fields: &[String],
    count: Option<u32>,
    key: Option<&str>,
) {
    if let Some(fmt) = format {
        if fmt != "fields" {
            fail(&format!(
                "unsupported -T format '{}': only 'fields' is supported",
                fmt
            ));
        }
    }
    let compiled = match filter {
        Some(expr) => match CompiledFilter::compile(expr) {
            Ok(f) => Some(f),
            Err(e) => fail(&format!("invalid display filter '{}': {}", expr, e)),
        },
        None => None,
    };
    let mut options = sharkpipe_core::CaptureOptions::default();
    options.key = key.map(str::to_string);
    if let Ok(kp) = std::env::var("SSLKEYLOGFILE") {
        if let Ok(content) = std::fs::read_to_string(&kp) {
            options.keylog = Some(content);
        }
    }
    let capture = match Capture::from_file_with_options(read, &options) {
        Ok(c) => c,
        Err(e) => fail(&format!("failed to open '{}': {}", read, e)),
    };
    let fields_mode = format == Some("fields");
    let field_names: Vec<String> = if fields.is_empty() {
        vec!["frame.number".to_string()]
    } else {
        fields.to_vec()
    };
    let stdout = std::io::stdout();
    let mut w = std::io::BufWriter::new(stdout.lock());
    let mut printed: u32 = 0;
    for pkt in &capture.frames {
        if let Some(f) = &compiled {
            if !f.matches(pkt) {
                continue;
            }
        }
        if let Some(max) = count {
            if printed >= max {
                break;
            }
        }
        if fields_mode {
            let cols: Vec<String> = field_names
                .iter()
                .map(|n| field_column(pkt, n))
                .collect();
            let _ = writeln!(w, "{}", cols.join("\t"));
        } else {
            let number = pkt
                .display("frame.number")
                .map(str::to_string)
                .unwrap_or_else(|| pkt.meta.number.to_string());
            let protocols = pkt.display("frame.protocols").unwrap_or("");
            let _ = writeln!(w, "{}\t{}\t{}", number, protocols, pkt.info);
        }
        printed += 1;
    }
    let _ = w.flush();
}

fn main() {
    let cli = Cli::parse();
    let max_tokens = cli.max_tokens;
    if let Some(keylog) = cli.keylog.as_deref() {
        // Session::open reads SSLKEYLOGFILE as the default keylog source.
        std::env::set_var("SSLKEYLOGFILE", keylog);
    }
    // Resolve --key (inline PEM or path) once; the PEM is threaded into the
    // Session (all DSL subcommands) and the tshark-compatible path.
    let key_pem: Option<String> = match cli.key.as_deref() {
        Some(spec) if spec.contains("-----BEGIN") => Some(spec.to_string()),
        Some(spec) if spec.trim().is_empty() => None,
        Some(spec) => match std::fs::read_to_string(spec) {
            Ok(pem) => Some(pem),
            Err(e) => fail(&format!("key '{}': {}", spec, e)),
        },
        None => None,
    };
    match cli.command {
        Command::Eval {
            script,
            expr,
            stdin,
            strict,
            json,
        } => {
            if stdin && expr.is_some() {
                fail("use either -e or --stdin, not both");
            }
            if stdin && script.is_some() && script.as_deref() != Some("-") {
                fail("use either a positional script or --stdin, not both");
            }
            let read_stdin = stdin || script.as_deref() == Some("-") || expr.as_deref() == Some("-");
            let src = if read_stdin {
                let mut buf = String::new();
                if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
                    fail(&format!("failed to read script from stdin: {}", e));
                }
                // Windows PowerShell 5.1 prepends a UTF-8 BOM when piping text.
                buf.trim_start_matches('\u{feff}').to_string()
            } else if let Some(s) = expr.or(script) {
                s
            } else {
                Cli::command()
                    .error(
                        clap::error::ErrorKind::MissingRequiredArgument,
                        "a script is required: pass -e <SCRIPT>, a positional <SCRIPT>, or --stdin",
                    )
                    .exit();
            };
            eval_script(&src, strict, json, key_pem.as_deref(), max_tokens);
        }
        Command::Inspect { topic } => {
            let session = Session::new();
            match session.inspect(topic.as_deref()) {
                Ok(text) => match sharkpipe_lang::budget::apply_budget(&text, max_tokens) {
                    Ok((text, _truncated)) => println!("{}", text),
                    Err(e) => fail(&e),
                },
                Err(e) => fail(&e.to_string()),
            }
        }
        Command::Summary {
            file,
            json,
            format,
            fail_on_severity,
            fail_on,
        } => {
            if format.is_some() || fail_on_severity.is_some() || fail_on.is_some() {
                sarif::run_summary_ci(
                    &file,
                    format.as_deref(),
                    fail_on_severity.as_deref(),
                    fail_on.as_deref(),
                    key_pem.as_deref(),
                );
                return;
            }
            let src = format!("open(\"{}\") | summary()", escape_script_string(&file));
            eval_script_last(&src, false, json, key_pem.as_deref(), max_tokens);
        }
        Command::List {
            file,
            filter,
            fields,
            limit,
            json,
        } => {
            let mut src = format!("open(\"{}\")", escape_script_string(&file));
            if let Some(f) = filter.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                src.push_str(&format!(" | filter(\"{}\")", escape_script_string(f)));
            }
            let mut field_list: Vec<String> = match fields.as_deref() {
                Some(fs) => fs
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                None => vec!["frame".to_string(), "frame.protocols".to_string(), "info".to_string()],
            };
            if field_list.is_empty() {
                field_list.push("frame".to_string());
            }
            src.push_str(&format!(" | select({})", field_list.join(", ")));
            src.push_str(&format!(" | limit({})", limit));
            eval_script_last(&src, false, json, key_pem.as_deref(), max_tokens);
        }
        Command::Tshark {
            read,
            filter,
            format,
            fields,
            count,
            no_resolve,
        } => {
            // `-n` is accepted for compatibility; capture dissection is already
            // deterministic and performs no online name resolution.
            let _ = no_resolve;
            run_tshark(
                &read,
                filter.as_deref(),
                format.as_deref(),
                &fields,
                count,
                key_pem.as_deref(),
            );
        }
        Command::Mcp { print_config } => {
            if print_config {
                match std::env::current_exe() {
                    Ok(exe) => {
                        let exe = exe.canonicalize().unwrap_or(exe);
                        // Strip the Windows verbatim prefix (\\?\) so the
                        // command works with MCP clients.
                        let raw = exe.to_string_lossy().to_string();
                        let path = match raw.strip_prefix(r"\\?\") {
                            Some(stripped) => std::path::PathBuf::from(stripped),
                            None => std::path::PathBuf::from(raw),
                        };
                        println!("{}", sharkpipe_mcp::print_config_json(&path));
                    }
                    Err(e) => fail(&format!("failed to resolve current executable: {}", e)),
                }
            } else if let Err(e) = sharkpipe_mcp::run_stdio() {
                fail(&e.to_string());
            }
        }
        Command::Live {
            iface,
            count,
            seconds,
            out,
            summary,
            filter,
            rotate_size,
            rotate_seconds,
            ring,
        } => {
            // Validate the new option values before touching any device so
            // bad input fails fast with a clear message.
            let rotate_size_bytes = match rotate_size.as_deref() {
                Some(v) => match parse_size(v) {
                    Ok(n) => Some(n),
                    Err(e) => fail(&format!("invalid --rotate-size '{}': {}", v, e)),
                },
                None => None,
            };
            if rotate_seconds == Some(0) {
                fail("invalid --rotate-seconds '0': must be at least 1");
            }
            if ring == Some(0) {
                fail("invalid --ring '0': must be at least 1");
            }
            let Some(iface) = iface else {
                match sharkpipe_live::devices() {
                    Ok(devs) => {
                        for (i, d) in devs.iter().enumerate() {
                            println!("{}: {}", i, d.name);
                            if !d.description.is_empty() {
                                println!("   {}", d.description);
                            }
                        }
                    }
                    Err(e) => fail(&e.to_string()),
                }
                return;
            };
            let device = match iface.parse::<usize>() {
                Ok(idx) => match sharkpipe_live::devices() {
                    Ok(devs) => devs
                        .get(idx)
                        .map(|d| d.name.clone())
                        .unwrap_or_else(|| fail(&format!("no device at index {}", idx))),
                    Err(e) => fail(&e.to_string()),
                },
                Err(_) => iface,
            };
            let filter = filter
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let cfg = sharkpipe_live::CaptureConfig {
                count,
                seconds,
                filter: filter.map(|s| s.to_string()),
                rotate_size: rotate_size_bytes,
                rotate_seconds,
                ring,
            };
            if cfg.rotation_enabled() {
                match sharkpipe_live::capture_to_files(&device, Path::new(&out), &cfg) {
                    Ok(stats) => {
                        let kept = stats.kept_files();
                        println!(
                            "captured {} packets ({} bytes) -> {} file(s)",
                            stats.packets,
                            stats.bytes,
                            kept.len()
                        );
                        for f in &kept {
                            println!(
                                "  {} ({} packets, {} bytes)",
                                f.path.display(),
                                f.packets,
                                f.bytes
                            );
                        }
                        if summary {
                            for f in &kept {
                                let p = f.path.to_string_lossy();
                                let src =
                                    format!("open(\"{}\") | summary()", escape_script_string(&p));
                                eval_script_last(&src, false, false, key_pem.as_deref(), max_tokens);
                            }
                        }
                    }
                    Err(e) => fail(&e.to_string()),
                }
            } else {
                match sharkpipe_live::capture_to_file(&device, Path::new(&out), count, seconds, filter) {
                    Ok(stats) => {
                        println!(
                            "captured {} packets ({} bytes) -> {}",
                            stats.packets, stats.bytes, out
                        );
                        if summary {
                            let src =
                                format!("open(\"{}\") | summary()", escape_script_string(&out));
                            eval_script_last(&src, false, false, key_pem.as_deref(), max_tokens);
                        }
                    }
                    Err(e) => fail(&e.to_string()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_size;

    #[test]
    fn parse_size_bytes_and_suffixes() {
        assert_eq!(parse_size("1024"), Ok(1024));
        assert_eq!(parse_size(" 64 "), Ok(64));
        assert_eq!(parse_size("1K"), Ok(1024));
        assert_eq!(parse_size("2k"), Ok(2048));
        assert_eq!(parse_size("3M"), Ok(3 * 1024 * 1024));
        assert_eq!(parse_size("4m"), Ok(4 * 1024 * 1024));
        assert_eq!(parse_size("2MiB"), Ok(2 * 1024 * 1024));
        assert_eq!(parse_size("8KiB"), Ok(8 * 1024));
        assert_eq!(parse_size("512B"), Ok(512));
    }

    #[test]
    fn parse_size_rejects_bad_values() {
        assert!(parse_size("").is_err());
        assert!(parse_size("abc").is_err());
        assert!(parse_size("12X").is_err());
        assert!(parse_size("K").is_err());
        assert!(parse_size("0").is_err());
        assert!(parse_size("0K").is_err());
        assert!(parse_size("-5").is_err());
    }
}
