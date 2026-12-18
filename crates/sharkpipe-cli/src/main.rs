//! sharkpipe CLI — eval / inspect / summary / list / mcp.

use clap::{CommandFactory, Parser, Subcommand};
use sharkpipe_lang::{Output, Session};
use std::io::Read;
use std::path::Path;

#[derive(Parser)]
#[command(name = "sharkpipe", version, about = "AI-native headless packet analyzer")]
struct Cli {
    /// SSLKEYLOGFILE used to decrypt TLS streams
    #[arg(long = "keylog", global = true, value_name = "FILE")]
    keylog: Option<String>,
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
    /// Run the MCP server over stdio
    Mcp,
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

fn print_output(out: &Output, json: bool) {
    if json {
        match serde_json::to_string_pretty(&out.data) {
            Ok(s) => println!("{}", s),
            Err(e) => fail(&format!("failed to serialize output data: {}", e)),
        }
    } else {
        println!("{}", out.text);
    }
}

fn eval_script(src: &str, strict: bool, json: bool) {
    let mut session = Session::new();
    match session.eval(src, strict) {
        Ok(out) => print_output(&out, json),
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

fn main() {
    let cli = Cli::parse();
    if let Some(keylog) = cli.keylog.as_deref() {
        // Session::open reads SSLKEYLOGFILE as the default keylog source.
        std::env::set_var("SSLKEYLOGFILE", keylog);
    }
    match cli.command {
        Command::Eval {
            script,
            expr,
            stdin,
            strict,
            json,
        } => {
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
            eval_script(&src, strict, json);
        }
        Command::Inspect { topic } => {
            let session = Session::new();
            match session.inspect(topic.as_deref()) {
                Ok(text) => println!("{}", text),
                Err(e) => fail(&e.to_string()),
            }
        }
        Command::Summary { file, json } => {
            let src = format!("open(\"{}\") | summary()", escape_script_string(&file));
            eval_script(&src, false, json);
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
            eval_script(&src, false, json);
        }
        Command::Mcp => {
            if let Err(e) = sharkpipe_mcp::run_stdio() {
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
                                eval_script(&src, false, false);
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
                            eval_script(&src, false, false);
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
