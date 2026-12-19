//! M39 `--max-tokens` CLI integration tests.

use std::path::PathBuf;
use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sharkpipe"))
        .args(args)
        .output()
        .expect("failed to run sharkpipe")
}

fn demo() -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("demo.pcapng");
    p.canonicalize()
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn est(s: &str) -> usize {
    (s.chars().count() + 3) / 4
}

fn trim_newline(s: &str) -> &str {
    s.trim_end_matches(|c| c == '\n' || c == '\r')
}

#[test]
fn summary_max_tokens_truncates_deterministically() {
    let d = demo();

    // Baseline (no budget) is unchanged and complete.
    let base = run(&["summary", &d]);
    assert!(
        base.status.success(),
        "summary failed: {}",
        String::from_utf8_lossy(&base.stderr)
    );
    let base_text = String::from_utf8_lossy(&base.stdout);
    assert!(base_text.contains("101 frames"), "baseline: {}", base_text);
    assert!(!base_text.contains("[truncated: "), "baseline: {}", base_text);

    // The full summary is ~170 tokens; budgets at or above that leave it intact.
    for n in [40usize, 50, 100] {
        let ns = n.to_string();
        let out = run(&["summary", &d, "--max-tokens", &ns]);
        assert!(
            out.status.success(),
            "summary --max-tokens {} failed: {}",
            n,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let text = trim_newline(&stdout);
        assert!(
            est(text) <= n,
            "n={} estimate {} > {} for {:?}",
            n,
            est(text),
            n,
            text
        );
        assert!(
            text.contains("[truncated: "),
            "n={} missing marker: {:?}",
            n,
            text
        );
        assert!(
            text.contains(" chars; raise --max-tokens or narrow with filter/select]"),
            "n={} bad marker: {:?}",
            n,
            text
        );
        assert!(text.contains(" of "), "n={} marker: {:?}", n, text);

        // Determinism: a second identical run produces byte-identical stdout.
        let out2 = run(&["summary", &d, "--max-tokens", &ns]);
        assert_eq!(out.stdout, out2.stdout, "n={} not deterministic", n);
    }

    // A budget larger than the full output leaves it byte-identical to baseline.
    let big = run(&["summary", &d, "--max-tokens", "2000"]);
    assert!(big.status.success());
    assert_eq!(big.stdout, base.stdout, "budget above full size must not alter output");
}

#[test]
fn eval_max_tokens_truncates_and_is_deterministic() {
    let d = demo();
    let script = format!(
        "open(\"{}\") | select(frame, dns.qry.name) | limit(999)",
        d
    );
    for n in [60usize, 50, 100, 200] {
        let ns = n.to_string();
        let out = run(&["eval", "-e", &script, "--max-tokens", &ns]);
        assert!(
            out.status.success(),
            "eval --max-tokens {} failed: {}",
            n,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let text = trim_newline(&stdout);
        assert!(
            est(text) <= n,
            "n={} estimate {} > {} for {:?}",
            n,
            est(text),
            n,
            text
        );
        assert!(
            text.contains("[truncated: "),
            "n={} missing marker: {:?}",
            n,
            text
        );
        let out2 = run(&["eval", "-e", &script, "--max-tokens", &ns]);
        assert_eq!(out.stdout, out2.stdout, "n={} not deterministic", n);
    }
}

#[test]
fn list_and_inspect_max_tokens_truncate() {
    let d = demo();
    for n in [50usize, 100, 200] {
        let ns = n.to_string();
        let out = run(&["list", &d, "--max-tokens", &ns]);
        assert!(
            out.status.success(),
            "list --max-tokens {} failed: {}",
            n,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let text = trim_newline(&stdout);
        assert!(est(text) <= n, "list n={} estimate {} > {}", n, est(text), n);
        assert!(text.contains("[truncated: "), "list n={}: {:?}", n, text);
    }
    for n in [50usize, 100, 200] {
        let ns = n.to_string();
        let out = run(&["inspect", "dsl", "--max-tokens", &ns]);
        assert!(
            out.status.success(),
            "inspect --max-tokens {} failed: {}",
            n,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let text = trim_newline(&stdout);
        assert!(est(text) <= n, "inspect n={} estimate {} > {}", n, est(text), n);
        assert!(text.contains("[truncated: "), "inspect n={}: {:?}", n, text);
        let out2 = run(&["inspect", "dsl", "--max-tokens", &ns]);
        assert_eq!(out.stdout, out2.stdout, "inspect n={} not deterministic", n);
    }
    // No budget leaves inspect output full (no marker).
    let full = run(&["inspect", "dsl"]);
    assert!(full.status.success());
    let full_text = String::from_utf8_lossy(&full.stdout);
    assert!(full_text.contains("Pipe DSL"), "inspect dsl text: {}", full_text);
    assert!(!full_text.contains("[truncated: "));
}

#[test]
fn max_tokens_too_small_exits_1() {
    let d = demo();
    for bad in ["1", "0"] {
        let out = run(&["summary", &d, "--max-tokens", bad]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "--max-tokens {} must exit 1",
            bad
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("token budget too small"),
            "stderr for {}: {}",
            bad,
            stderr
        );
    }
    // Same for inspect.
    let out = run(&["inspect", "dsl", "--max-tokens", "1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("token budget too small")
    );
}

#[test]
fn dsl_budget_statement_applies_in_cli_and_json_is_not_truncated() {
    let d = demo();
    let script = format!("open(\"{}\") | budget(30) | summary()", d);

    // Text output: the summary statement is truncated by the DSL budget.
    let out = run(&["eval", "-e", &script]);
    assert!(
        out.status.success(),
        "eval budget failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains("[truncated: "),
        "expected budget truncation: {:?}",
        stdout
    );
    assert!(stdout.contains("chars; raise --max-tokens"), "stdout: {:?}", stdout);

    // --json data keeps the full structured data plus data.truncated=true;
    // --max-tokens does not truncate JSON output.
    let json_out = run(&["eval", "-e", &script, "--json"]);
    assert!(
        json_out.status.success(),
        "eval --json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let v: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("--json must be valid JSON");
    let outputs = v["outputs"].as_array().expect("multi outputs array");
    assert_eq!(outputs.len(), 3);
    assert_eq!(outputs[0]["command"], "open");
    assert_eq!(outputs[1]["command"], "budget");
    assert_eq!(outputs[1]["data"]["max_tokens"], 30);
    assert_eq!(outputs[2]["command"], "summary");
    assert_eq!(outputs[2]["data"]["truncated"], true);
    assert_eq!(outputs[2]["data"]["frames"], 101, "data must not be truncated");

    let json_limited = run(&["eval", "-e", &script, "--json", "--max-tokens", "20"]);
    assert!(json_limited.status.success());
    assert_eq!(
        json_out.stdout, json_limited.stdout,
        "--max-tokens must not truncate --json output"
    );
}
