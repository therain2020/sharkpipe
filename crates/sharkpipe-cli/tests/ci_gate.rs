//! M38 CI gate tests: exit-code contract (0/2/1), SARIF 2.1.0 structure,
//! determinism, and the composite action / docs artifacts.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sharkpipe"))
        .args(args)
        .output()
        .expect("failed to run sharkpipe")
}

fn repo_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root")
        .to_path_buf()
}

/// Checked-in demo capture (101 frames, 7 findings across 7 categories).
fn demo_pcap() -> String {
    let p = repo_root().join("demo.pcapng");
    assert!(p.exists(), "demo.pcapng missing at {}", p.display());
    p.to_string_lossy().to_string()
}

const EXPECTED_RULES: usize = 16;

#[test]
fn exit_code_clean_is_zero() {
    let demo = demo_pcap();
    let demo = demo.as_str();

    // --format sarif without any gate -> 0
    let out = run(&["summary", demo, "--format", "sarif"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // threshold above every finding on demo -> 0, output still printed
    let out = run(&["summary", demo, "--fail-on-severity", "high"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("101 frames"));

    // valid category that demo does not trigger -> 0
    let out = run(&["summary", demo, "--fail-on", "tcp_dup_ack"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // sarif + non-matching gate -> 0
    let out = run(&[
        "summary",
        demo,
        "--format",
        "sarif",
        "--fail-on-severity",
        "high",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.stdout.is_empty());
}

#[test]
fn exit_code_hit_is_two() {
    let demo = demo_pcap();
    let demo = demo.as_str();

    let cases: &[&[&str]] = &[
        &["summary", demo, "--fail-on-severity", "info"],
        &["summary", demo, "--fail-on-severity", "low"],
        &["summary", demo, "--fail-on-severity", "medium"],
        &["summary", demo, "--fail-on-severity", "LOW"],
        &["summary", demo, "--fail-on", "tcp_zero_window"],
        &["summary", demo, "--fail-on", "http_basic_auth,tcp_zero_window"],
        &["summary", demo, "--fail-on", "HTTP_BASIC_AUTH"],
        &["summary", demo, "--format", "text", "--fail-on", "tcp_rst"],
        &["summary", demo, "--format", "json", "--fail-on-severity", "low"],
        &[
            "summary",
            demo,
            "--format",
            "sarif",
            "--fail-on-severity",
            "medium",
        ],
        &[
            "summary",
            demo,
            "--format",
            "SARIF",
            "--fail-on",
            "tcp_zero_window",
        ],
    ];
    for args in cases {
        let out = run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args {:?} should exit 2; stderr: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.stdout.is_empty(),
            "args {:?} must still print the requested output before exiting 2",
            args
        );
        assert!(
            out.stderr.is_empty(),
            "args {:?} must not write diagnostics to stderr on a gate hit: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // text output on gate hit is the normal summary text
    let out = run(&["summary", demo, "--fail-on-severity", "low"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("101 frames"), "stdout: {}", stdout);
    assert!(stdout.contains("[medium] tcp_zero_window"), "stdout: {}", stdout);

    // json output on gate hit is the normal summary JSON
    let out = run(&[
        "summary",
        demo,
        "--format",
        "json",
        "--fail-on-severity",
        "medium",
    ]);
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("json stdout must stay valid JSON");
    assert_eq!(v["frames"], 101);
    assert_eq!(v["findings_count"], 7);

    // sarif output on gate hit is still a complete SARIF document
    let out = run(&[
        "summary",
        demo,
        "--format",
        "sarif",
        "--fail-on-severity",
        "medium",
    ]);
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("sarif stdout must stay valid JSON");
    assert_eq!(doc["version"], "2.1.0");
    assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 7);
}

#[test]
fn exit_code_config_error_is_one() {
    let demo = demo_pcap();
    let demo = demo.as_str();

    // unknown --format
    let out = run(&["summary", demo, "--format", "xml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "stdout must stay clean on config error");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--format"), "stderr: {}", stderr);
    assert!(stderr.contains("xml"), "stderr: {}", stderr);
    assert!(stderr.contains("sarif"), "stderr should list valid formats: {}", stderr);

    // unknown --fail-on-severity (lists the valid ladder)
    let out = run(&["summary", demo, "--fail-on-severity", "bogus"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("bogus"), "stderr: {}", stderr);
    for valid in ["info", "low", "medium", "high"] {
        assert!(
            stderr.contains(valid),
            "stderr should list '{}': {}",
            valid,
            stderr
        );
    }

    // unknown --fail-on category (lists valid categories)
    let out = run(&["summary", demo, "--fail-on", "nonexistent_cat"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("nonexistent_cat"), "stderr: {}", stderr);
    assert!(
        stderr.contains("tcp_zero_window") && stderr.contains("http_basic_auth"),
        "stderr should list valid categories: {}",
        stderr
    );

    // empty --fail-on list
    let out = run(&["summary", demo, "--fail-on", ""]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());

    // unknown category wins over --format sarif: nothing on stdout
    let out = run(&["summary", demo, "--format", "sarif", "--fail-on", "nope"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("nope"));

    // unreadable capture file
    let out = run(&["summary", "no-such-capture.pcapng", "--format", "sarif"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).to_lowercase().contains("error"));

    let out = run(&[
        "summary",
        "no-such-capture.pcapng",
        "--fail-on-severity",
        "low",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn sarif_document_structure_on_demo() {
    let demo = demo_pcap();
    let out = run(&["summary", &demo, "--format", "sarif"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "stderr must stay clean on success: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("sarif stdout must be valid JSON");
    assert_eq!(
        doc["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(doc["version"], "2.1.0");

    let runs = doc["runs"].as_array().expect("runs must be an array");
    assert_eq!(runs.len(), 1);
    let driver = &runs[0]["tool"]["driver"];
    assert_eq!(driver["name"], "sharkpipe");
    assert_eq!(
        driver["informationUri"],
        "https://github.com/therain2020/sharkpipe"
    );
    assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));

    let rules = driver["rules"].as_array().expect("rules must be an array");
    assert_eq!(rules.len(), EXPECTED_RULES, "one rule per finding category");
    let rule_ids: Vec<&str> = rules
        .iter()
        .map(|r| r["id"].as_str().expect("rule id"))
        .collect();
    let unique: BTreeSet<&str> = rule_ids.iter().copied().collect();
    assert_eq!(unique.len(), EXPECTED_RULES, "rule ids must be unique");
    for r in rules {
        let title = r["shortDescription"]["text"].as_str().unwrap_or("");
        assert!(
            !title.is_empty(),
            "rule {} missing shortDescription.text",
            r["id"]
        );
        let level = r["defaultConfiguration"]["level"].as_str().unwrap_or("");
        assert!(
            matches!(level, "error" | "warning" | "note"),
            "rule {} has invalid level '{}'",
            r["id"],
            level
        );
    }

    let results = runs[0]["results"].as_array().expect("results must be an array");
    assert_eq!(results.len(), 7, "demo.pcapng has 7 findings");

    let mut seen_categories: BTreeSet<String> = BTreeSet::new();
    for r in results {
        let rule_id = r["ruleId"].as_str().expect("result ruleId");
        assert!(
            rule_ids.contains(&rule_id),
            "result ruleId '{}' is not declared in rules",
            rule_id
        );
        seen_categories.insert(rule_id.to_string());

        let level = r["level"].as_str().expect("result level");
        let severity = r["properties"]["severity"]
            .as_str()
            .expect("properties.severity");
        match severity {
            "high" => assert_eq!(level, "error"),
            "medium" => assert_eq!(level, "warning"),
            "low" | "info" => assert_eq!(level, "note"),
            other => panic!("unexpected finding severity '{}'", other),
        }

        let frames = r["properties"]["frames"]
            .as_array()
            .expect("properties.frames must be an array");
        assert!(!frames.is_empty(), "frames must be non-empty for {}", rule_id);
        assert!(
            frames.iter().all(|f| f.as_u64().is_some()),
            "frames must be numbers for {}",
            rule_id
        );

        let msg = r["message"]["text"].as_str().unwrap_or("");
        assert!(!msg.is_empty(), "message.text must be non-empty for {}", rule_id);

        let uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .expect("artifactLocation.uri");
        assert_eq!(uri, demo.as_str(), "uri must be the file argument as given");
    }
    assert_eq!(
        seen_categories.len(),
        7,
        "demo's 7 findings span 7 distinct categories"
    );

    // medium finding -> warning, with the exact frame list
    let zw = results
        .iter()
        .find(|r| r["ruleId"] == "tcp_zero_window")
        .expect("tcp_zero_window result");
    assert_eq!(zw["level"], "warning");
    assert_eq!(zw["properties"]["severity"], "medium");
    assert!(
        zw["message"]["text"]
            .as_str()
            .unwrap()
            .starts_with("TCP zero window advertised: "),
        "message: {}",
        zw["message"]["text"]
    );
    assert_eq!(zw["properties"]["frames"], serde_json::json!([9, 35, 60, 85]));

    // low finding -> note
    let basic = results
        .iter()
        .find(|r| r["ruleId"] == "http_basic_auth")
        .expect("http_basic_auth result");
    assert_eq!(basic["level"], "note");
    assert_eq!(basic["properties"]["severity"], "low");

    // info finding -> note
    let rst = results
        .iter()
        .find(|r| r["ruleId"] == "tcp_rst")
        .expect("tcp_rst result");
    assert_eq!(rst["level"], "note");
    assert_eq!(rst["properties"]["severity"], "info");
}

#[test]
fn sarif_output_is_deterministic() {
    let demo = demo_pcap();
    let a = run(&["summary", &demo, "--format", "sarif"]);
    let b = run(&["summary", &demo, "--format", "sarif"]);
    assert_eq!(a.status.code(), Some(0));
    assert_eq!(b.status.code(), Some(0));
    assert!(!a.stdout.is_empty());
    assert_eq!(
        a.stdout, b.stdout,
        "SARIF output must be byte-identical across runs"
    );

    // a gate changes only the exit code, never the bytes on stdout
    let c = run(&[
        "summary",
        &demo,
        "--format",
        "sarif",
        "--fail-on-severity",
        "low",
    ]);
    assert_eq!(c.status.code(), Some(2));
    assert_eq!(a.stdout, c.stdout);
}

#[test]
fn format_text_and_json_match_plain_summary() {
    let demo = demo_pcap();
    let demo = demo.as_str();

    // --format text == plain summary (default output)
    let plain = run(&["summary", demo]);
    let text = run(&["summary", demo, "--format", "text"]);
    assert_eq!(plain.status.code(), Some(0));
    assert_eq!(text.status.code(), Some(0));
    assert_eq!(
        text.stdout, plain.stdout,
        "--format text must print the same text as plain summary"
    );
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("101 frames"), "stdout: {}", stdout);

    // --format is case-insensitive
    let upper = run(&["summary", demo, "--format", "TEXT"]);
    assert_eq!(upper.status.code(), Some(0));
    assert_eq!(upper.stdout, plain.stdout);

    // --format json == summary --json
    let json_flag = run(&["summary", demo, "--json"]);
    let json_fmt = run(&["summary", demo, "--format", "json"]);
    assert_eq!(json_flag.status.code(), Some(0));
    assert_eq!(json_fmt.status.code(), Some(0));
    assert_eq!(
        json_fmt.stdout, json_flag.stdout,
        "--format json must print the same JSON as summary --json"
    );
    let v: serde_json::Value =
        serde_json::from_slice(&json_fmt.stdout).expect("valid JSON output");
    assert_eq!(v["frames"], 101);
    assert_eq!(v["findings_count"], 7);

    // gate hit keeps the normal output and just changes the exit code
    let gated_text = run(&["summary", demo, "--fail-on-severity", "medium"]);
    assert_eq!(gated_text.status.code(), Some(2));
    assert_eq!(gated_text.stdout, plain.stdout);

    let gated_json = run(&[
        "summary",
        demo,
        "--format",
        "json",
        "--fail-on-severity",
        "medium",
    ]);
    assert_eq!(gated_json.status.code(), Some(2));
    assert_eq!(gated_json.stdout, json_flag.stdout);
}

#[test]
fn action_yml_declares_composite_ci_gate() {
    let path = repo_root().join("action.yml");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("action.yml must exist at {}: {}", path.display(), e));
    assert!(!text.contains('\t'), "action.yml must not contain tabs");
    for needle in [
        "name: sharkpipe",
        "using: \"composite\"",
        "path:",
        "fail-on-severity:",
        "fail-on:",
        "sarif-file:",
        "version:",
        "shell: bash",
        "--format sarif",
        "SHA256SUMS.txt",
        "linux-x86_64.tar.gz",
        "outputs:",
        "GITHUB_OUTPUT",
        "releases/download/",
    ] {
        assert!(
            text.contains(needle),
            "action.yml must contain '{}'",
            needle
        );
    }
    // every `run:` step declares shell: bash
    let run_steps = text.matches("run: |").count();
    let bash_steps = text.matches("shell: bash").count();
    assert!(run_steps >= 2, "expected download + gate run steps, got {}", run_steps);
    assert_eq!(
        run_steps, bash_steps,
        "every run step in the composite action must set `shell: bash`"
    );
}

#[test]
fn ci_docs_document_exit_codes_and_action() {
    let path = repo_root().join("docs").join("ci.md");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("docs/ci.md must exist at {}: {}", path.display(), e));
    for needle in [
        "exit",
        "fail-on-severity",
        "fail-on",
        "--format sarif",
        "2.1.0",
        "upload-sarif",
        "security-events: write",
        "action.yml",
        "tcp_zero_window",
    ] {
        assert!(
            text.contains(needle),
            "docs/ci.md must document '{}'",
            needle
        );
    }
}
