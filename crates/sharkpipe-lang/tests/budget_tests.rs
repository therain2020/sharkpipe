//! M39 token-budget DSL tests: `budget(n)` / `budget()`, session truncation,
//! multi-statement eval, tx snapshots and inspect docs.

use sharkpipe_lang::budget::estimate_tokens;
use sharkpipe_lang::{LangError, Session};
use std::path::PathBuf;

fn demo_path() -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("demo.pcapng");
    p.canonicalize()
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn dsl(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn open_cmd() -> String {
    format!("open(\"{}\")", dsl(&demo_path()))
}

#[test]
fn budget_sets_truncates_and_clears() {
    let mut s = Session::new();
    let out = s.eval(&open_cmd(), false).unwrap();
    assert!(out.text.contains("101 frames"), "text: {}", out.text);
    assert_eq!(s.token_budget(), None);

    // Setting the budget returns a short confirmation; the new budget does
    // not govern the budget statement's own output.
    let out = s.eval("budget(30)", false).unwrap();
    assert_eq!(out.command, "budget");
    assert_eq!(out.data["max_tokens"], 30);
    assert_eq!(s.token_budget(), Some(30));
    assert!(out.text.contains("token budget set to 30"), "text: {}", out.text);
    assert!(!out.text.contains("[truncated: "));

    // Subsequent statements are truncated; data is not cut, only flagged.
    let out = s.eval("summary()", false).unwrap();
    assert!(
        estimate_tokens(&out.text) <= 30,
        "estimate {} > 30 for {:?}",
        estimate_tokens(&out.text),
        out.text
    );
    assert!(out.text.contains("[truncated: "), "text: {}", out.text);
    assert!(
        out.text
            .contains(" chars; raise --max-tokens or narrow with filter/select]"),
        "text: {}",
        out.text
    );
    assert_eq!(out.data["truncated"], true);
    assert_eq!(out.data["frames"], 101, "data itself is not truncated");

    // Named argument is accepted too.
    let out = s.eval("budget(tokens=40)", false).unwrap();
    assert_eq!(out.data["max_tokens"], 40);
    assert_eq!(s.token_budget(), Some(40));

    // budget() clears it: subsequent output is unchanged again.
    let out = s.eval("budget()", false).unwrap();
    assert_eq!(out.data["max_tokens"], serde_json::Value::Null);
    assert_eq!(s.token_budget(), None);
    assert!(out.text.contains("cleared"), "text: {}", out.text);
    let out = s.eval("summary()", false).unwrap();
    assert!(!out.text.contains("[truncated: "), "text: {}", out.text);
    assert!(out.text.contains("101 frames"));
    assert!(out.data.get("truncated").is_none());
}

#[test]
fn budget_argument_validation() {
    let mut s = Session::new();

    // n = 0 and negative values are argument errors.
    let e = s.eval("budget(0)", false).unwrap_err();
    match e {
        LangError::Eval { command, message, .. } => {
            assert_eq!(command, "budget");
            assert!(message.contains("budget must be >= 1"), "msg: {}", message);
        }
        other => panic!("unexpected error: {:?}", other),
    }
    assert_eq!(s.token_budget(), None);

    let e = s.eval("budget(-5)", false).unwrap_err();
    match e {
        LangError::Eval { message, .. } => assert!(message.contains("budget must be >= 1")),
        other => panic!("unexpected error: {:?}", other),
    }

    let e = s.eval("budget(\"abc\")", false).unwrap_err();
    match e {
        LangError::Eval { message, .. } => assert!(message.contains("integer"), "msg: {}", message),
        other => panic!("unexpected error: {:?}", other),
    }
    assert_eq!(s.token_budget(), None);
}

#[test]
fn budget_too_small_is_reported_and_clear_still_works() {
    let mut s = Session::new();
    s.eval(&open_cmd(), false).unwrap();
    // A budget that cannot fit the truncation marker applies to later statements.
    s.eval("budget(1)", false).unwrap();
    assert_eq!(s.token_budget(), Some(1));

    let e = s.eval("summary()", false).unwrap_err();
    match e {
        LangError::Eval { command, message, .. } => {
            assert_eq!(command, "summary");
            assert!(message.contains("token budget too small"), "msg: {}", message);
        }
        other => panic!("unexpected error: {:?}", other),
    }

    // Clearing the budget is never blocked by the previous (too small) budget.
    let out = s.eval("budget()", false).unwrap();
    assert_eq!(out.data["max_tokens"], serde_json::Value::Null);
    assert_eq!(s.token_budget(), None);
    let out = s.eval("summary()", false).unwrap();
    assert!(out.text.contains("101 frames"));
}

#[test]
fn eval_all_honors_budget_for_subsequent_statements() {
    let mut s = Session::new();
    let script = format!("{} | budget(30) | summary()", open_cmd());
    let outs = s.eval_all(&script, false).unwrap();
    assert_eq!(outs.len(), 3);
    assert_eq!(outs[0].command, "open");
    assert!(!outs[0].text.contains("[truncated: "), "open text: {}", outs[0].text);
    assert_eq!(outs[1].command, "budget");
    assert_eq!(outs[1].data["max_tokens"], 30);
    assert_eq!(outs[2].command, "summary");
    assert!(
        estimate_tokens(&outs[2].text) <= 30,
        "estimate {} > 30",
        estimate_tokens(&outs[2].text)
    );
    assert!(outs[2].text.contains("[truncated: "), "text: {}", outs[2].text);
    assert_eq!(outs[2].data["truncated"], true);
    assert_eq!(outs[2].data["frames"], 101);
}

#[test]
fn budget_persists_across_eval_calls() {
    let mut s = Session::new();
    let outs = s
        .eval_all(
            &format!("{} | budget(30) | summary()", open_cmd()),
            false,
        )
        .unwrap();
    let summary = outs.last().unwrap();
    assert!(estimate_tokens(&summary.text) <= 30);
    assert!(summary.text.contains("[truncated: "), "text: {}", summary.text);
    assert_eq!(summary.data["truncated"], true);

    // Next eval call still uses the stored budget.
    let out = s.eval("select(frame, dns.qry.name)", false).unwrap();
    assert!(estimate_tokens(&out.text) <= 30);
    assert!(out.text.contains("[truncated: "));
}

#[test]
fn tx_snapshots_restore_and_reset_budget() {
    let mut s = Session::new();
    s.eval(&open_cmd(), false).unwrap();

    // checkpoint -> budget -> rollback restores None.
    s.tx("checkpoint", None).unwrap();
    s.eval("budget(30)", false).unwrap();
    assert_eq!(s.token_budget(), Some(30));
    s.tx("rollback", None).unwrap();
    assert_eq!(s.token_budget(), None);
    let out = s.eval("summary()", false).unwrap();
    assert!(!out.text.contains("[truncated: "), "text: {}", out.text);

    // budget -> undo restores None.
    s.eval("budget(30)", false).unwrap();
    assert_eq!(s.token_budget(), Some(30));
    s.tx("undo", None).unwrap();
    assert_eq!(s.token_budget(), None);

    // reset clears the budget.
    s.eval("budget(30)", false).unwrap();
    let _ = s.tx("reset", None).unwrap();
    assert_eq!(s.token_budget(), None);
}

#[test]
fn no_budget_output_is_unchanged_regression() {
    let mut s = Session::new();
    let script = format!(
        "{} | summary()",
        open_cmd()
    );
    let outs = s.eval_all(&script, false).unwrap();
    assert_eq!(outs.len(), 2);
    let summary = &outs[1];
    assert!(summary.text.contains("101 frames"), "text: {}", summary.text);
    assert!(!summary.text.contains("[truncated: "));
    assert!(
        summary.data.get("truncated").is_none(),
        "data must not gain truncated without a budget: {}",
        summary.data
    );
    assert_eq!(summary.data["frames"], 101);
}

#[test]
fn inspect_limits_documents_token_budget() {
    let s = Session::new();
    let limits = s.inspect(Some("limits")).unwrap();
    for term in [
        "--max-tokens",
        "chars/4",
        "[truncated: X of Y chars; raise --max-tokens or narrow with filter/select]",
        "budget(n)",
        "budget()",
        "data.truncated",
    ] {
        assert!(limits.contains(term), "limits missing {}: {}", term, limits);
    }
    let out_schema = s.inspect(Some("output-schema")).unwrap();
    assert!(out_schema.contains("budget: {max_tokens}"), "output-schema: {}", out_schema);
    assert!(out_schema.contains("\"truncated\": true"), "output-schema: {}", out_schema);
    let dsl_text = s.inspect(Some("dsl")).unwrap();
    assert!(dsl_text.contains("budget(n)"), "dsl: {}", dsl_text);
    assert!(dsl_text.contains("budget()"), "dsl: {}", dsl_text);
}
