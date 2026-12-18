//! sharkpipe CLI — eval / inspect / summary / list / mcp.

use clap::{CommandFactory, Parser, Subcommand};
use sharkpipe_lang::{Output, Session};
use std::io::Read;

#[derive(Parser)]
#[command(name = "sharkpipe", version, about = "AI-native headless packet analyzer")]
struct Cli {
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
    }
}
