//! sharkpipe-wasm — bare C ABI over the sharkpipe kernel for browsers and Node.
//!
//! Fixed contract (v0.6 plan, M36):
//! - [`sharkpipe_alloc`] / [`sharkpipe_free`] — raw byte blocks owned by the caller.
//! - [`sharkpipe_eval`] — evaluates a Pipe-DSL script against capture bytes and
//!   returns a compact UTF-8 JSON envelope `{ok, text, data, error}`.
//! - [`sharkpipe_version`] — crate version string.
//!
//! Every returned buffer is allocated with [`sharkpipe_alloc`] semantics and
//! must be released by the caller with [`sharkpipe_free`] using the exact byte
//! length written to `out_len_ptr`. No function may panic across the FFI
//! boundary: invalid arguments and internal failures become `ok:false`
//! envelopes.

use std::alloc::{alloc, dealloc, Layout};

use serde_json::Value as JsonValue;

/// Sanity cap on caller-supplied byte lengths (defends against bogus lengths
/// in addition to the null-pointer checks).
const MAX_INPUT_BYTES: usize = 256 * 1024 * 1024;
const MAX_SCRIPT_BYTES: usize = 16 * 1024 * 1024;

#[no_mangle]
pub extern "C" fn sharkpipe_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    match Layout::from_size_align(len, 1) {
        Ok(layout) => unsafe { alloc(layout) },
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn sharkpipe_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        unsafe { dealloc(ptr, layout) };
    }
}

/// Allocate a block with `sharkpipe_alloc` semantics, copy `bytes` into it and
/// write the byte length into `out_len_ptr` (when non-null).
fn write_out(bytes: &[u8], out_len_ptr: *mut usize) -> *mut u8 {
    let out = sharkpipe_alloc(bytes.len());
    if out.is_null() {
        if !out_len_ptr.is_null() {
            unsafe { *out_len_ptr = 0 };
        }
        return std::ptr::null_mut();
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        if !out_len_ptr.is_null() {
            *out_len_ptr = bytes.len();
        }
    }
    out
}

fn json_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// `{"ok":true,"text":<text>,"data":<data>,"error":null}` (compact, field order fixed).
fn ok_envelope(text: &str, data: &JsonValue) -> Vec<u8> {
    let data_json = serde_json::to_string(data).unwrap_or_else(|_| "null".to_string());
    format!(
        "{{\"ok\":true,\"text\":{},\"data\":{},\"error\":null}}",
        json_string(text),
        data_json
    )
    .into_bytes()
}

/// `{"ok":false,"text":"","data":null,"error":<message>}` (compact, field order fixed).
fn err_envelope(message: &str) -> Vec<u8> {
    format!(
        "{{\"ok\":false,\"text\":\"\",\"data\":null,\"error\":{}}}",
        json_string(message)
    )
    .into_bytes()
}

/// Run `script` against an in-memory session. `input` is opened before the
/// script runs; an empty/whitespace-only script defaults to `summary()`.
fn eval_script_inner(input: Option<&[u8]>, script: &str) -> Result<(String, JsonValue), String> {
    let mut session = sharkpipe_lang::Session::new();
    if let Some(bytes) = input {
        session
            .open_bytes("capture", bytes)
            .map_err(|e| e.to_string())?;
    }
    let script = if script.trim().is_empty() {
        "summary()"
    } else {
        script
    };
    let outputs = session.eval_all(script, false).map_err(|e| e.to_string())?;
    let out = sharkpipe_lang::combine_outputs(&outputs);
    Ok((out.text, out.data))
}

fn eval_to_envelope(
    input_ptr: *const u8,
    input_len: usize,
    script_ptr: *const u8,
    script_len: usize,
) -> Vec<u8> {
    if input_len > MAX_INPUT_BYTES {
        return err_envelope("input too large");
    }
    if script_len > MAX_SCRIPT_BYTES {
        return err_envelope("script too large");
    }
    let input: Option<&[u8]> = if input_len == 0 {
        None
    } else if input_ptr.is_null() {
        return err_envelope("input_ptr is null with non-zero input_len");
    } else {
        // SAFETY: caller guarantees [input_ptr, input_ptr + input_len) is valid.
        Some(unsafe { std::slice::from_raw_parts(input_ptr, input_len) })
    };
    let script_bytes: &[u8] = if script_len == 0 {
        &[]
    } else if script_ptr.is_null() {
        return err_envelope("script_ptr is null with non-zero script_len");
    } else {
        // SAFETY: caller guarantees [script_ptr, script_ptr + script_len) is valid.
        unsafe { std::slice::from_raw_parts(script_ptr, script_len) }
    };
    let script = match std::str::from_utf8(script_bytes) {
        Ok(s) => s,
        Err(_) => return err_envelope("script is not valid UTF-8"),
    };
    match eval_script_inner(input, script) {
        Ok((text, data)) => ok_envelope(&text, &data),
        Err(message) => err_envelope(&message),
    }
}

/// Evaluate `script` against capture bytes; returns a compact JSON envelope
/// `{ok, text, data, error}` allocated with `sharkpipe_alloc` semantics and
/// writes its byte length into `out_len_ptr`. The caller must release the
/// returned buffer with `sharkpipe_free(ptr, len)`.
///
/// `input_len == 0` starts the session with no capture (the script must not
/// rely on a loaded capture). A non-null `input_ptr` with `input_len > 0` is
/// opened before the script runs via `Session::open_bytes` (source label
/// `"capture"`). An empty/whitespace-only script defaults to `summary()`.
#[no_mangle]
pub extern "C" fn sharkpipe_eval(
    input_ptr: *const u8,
    input_len: usize,
    script_ptr: *const u8,
    script_len: usize,
    out_len_ptr: *mut usize,
) -> *mut u8 {
    let envelope = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        eval_to_envelope(input_ptr, input_len, script_ptr, script_len)
    })) {
        Ok(env) => env,
        Err(_) => err_envelope("internal error in sharkpipe_eval"),
    };
    write_out(&envelope, out_len_ptr)
}

/// Crate version string (e.g. `"0.5.0"`), allocated with `sharkpipe_alloc`
/// semantics with its byte length written to `out_len_ptr`.
#[no_mangle]
pub extern "C" fn sharkpipe_version(out_len_ptr: *mut usize) -> *mut u8 {
    let v = env!("CARGO_PKG_VERSION");
    write_out(v.as_bytes(), out_len_ptr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn demo_capture() -> Vec<u8> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../demo.pcapng"
        );
        std::fs::read(path).expect("demo.pcapng readable")
    }

    /// Call the C ABI the way the JS glue does: copy buffers into
    /// `sharkpipe_alloc` blocks, call `sharkpipe_eval`, copy the envelope out,
    /// free everything. Returns the parsed envelope JSON.
    fn call_eval(input: Option<&[u8]>, script: &str) -> Value {
        let in_ptr = match input {
            Some(bytes) if !bytes.is_empty() => {
                let p = sharkpipe_alloc(bytes.len());
                assert!(!p.is_null());
                unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len()) };
                p
            }
            _ => std::ptr::null_mut(),
        };
        let in_len = if in_ptr.is_null() { 0 } else { input.unwrap().len() };

        let script_bytes = script.as_bytes();
        let script_ptr = if script_bytes.is_empty() {
            std::ptr::null_mut()
        } else {
            let p = sharkpipe_alloc(script_bytes.len());
            assert!(!p.is_null());
            unsafe { std::ptr::copy_nonoverlapping(script_bytes.as_ptr(), p, script_bytes.len()) };
            p
        };

        let mut out_len: usize = 0;
        let out_ptr = sharkpipe_eval(
            in_ptr,
            in_len,
            script_ptr,
            script_bytes.len(),
            &mut out_len as *mut usize,
        );
        assert!(!out_ptr.is_null());
        assert!(out_len > 0);
        let raw = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        sharkpipe_free(out_ptr, out_len);
        if !in_ptr.is_null() {
            sharkpipe_free(in_ptr, in_len);
        }
        if !script_ptr.is_null() {
            sharkpipe_free(script_ptr, script_bytes.len());
        }
        serde_json::from_slice(&raw).expect("envelope is valid JSON")
    }

    fn assert_ok(env: &Value) {
        assert_eq!(env["ok"], Value::Bool(true), "expected ok envelope, got {}", env);
        assert!(env["error"].is_null());
        assert!(env["text"].is_string());
    }

    fn assert_err(env: &Value) {
        assert_eq!(env["ok"], Value::Bool(false), "expected error envelope, got {}", env);
        assert_eq!(env["text"], Value::String(String::new()));
        assert!(env["data"].is_null());
        let msg = env["error"].as_str().expect("error is a string");
        assert!(!msg.is_empty(), "error message is non-empty");
    }

    #[test]
    fn alloc_free_roundtrip() {
        let p = sharkpipe_alloc(128);
        assert!(!p.is_null());
        unsafe {
            std::ptr::write_bytes(p, 0xAB, 128);
            assert_eq!(*p, 0xAB);
            assert_eq!(*p.add(127), 0xAB);
        }
        sharkpipe_free(p, 128);

        // Zero-length and null are no-ops, never crash.
        assert!(sharkpipe_alloc(0).is_null());
        sharkpipe_free(std::ptr::null_mut(), 0);
        sharkpipe_free(std::ptr::null_mut(), 64);
    }

    #[test]
    fn version_export_returns_crate_version() {
        let mut len: usize = 0;
        let p = sharkpipe_version(&mut len as *mut usize);
        assert!(!p.is_null());
        let v = unsafe { std::slice::from_raw_parts(p, len) }.to_vec();
        sharkpipe_free(p, len);
        let v = String::from_utf8(v).unwrap();
        assert_eq!(v, env!("CARGO_PKG_VERSION"));
        assert!(!v.is_empty());

        // Null out_len_ptr: still returns the string, writes no length.
        let p = sharkpipe_version(std::ptr::null_mut());
        assert!(!p.is_null());
        sharkpipe_free(p, env!("CARGO_PKG_VERSION").len());
    }

    #[test]
    fn eval_summary_on_demo_capture() {
        let cap = demo_capture();
        let env = call_eval(Some(&cap), "summary()");
        assert_ok(&env);
        let text = env["text"].as_str().unwrap();
        assert!(text.contains("101 frames"), "summary text: {}", text);
        assert!(env["data"].is_object());
    }

    #[test]
    fn eval_empty_script_defaults_to_summary() {
        let cap = demo_capture();
        let env = call_eval(Some(&cap), "   \n\t ");
        assert_ok(&env);
        assert!(env["text"].as_str().unwrap().contains("101 frames"));

        // Empty script with zero-length script buffer (null pointer) too.
        let mut out_len: usize = 0;
        let in_ptr = sharkpipe_alloc(cap.len());
        unsafe { std::ptr::copy_nonoverlapping(cap.as_ptr(), in_ptr, cap.len()) };
        let out_ptr = sharkpipe_eval(
            in_ptr,
            cap.len(),
            std::ptr::null(),
            0,
            &mut out_len as *mut usize,
        );
        let raw = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        sharkpipe_free(out_ptr, out_len);
        sharkpipe_free(in_ptr, cap.len());
        let env: Value = serde_json::from_slice(&raw).unwrap();
        assert_ok(&env);
        assert!(env["text"].as_str().unwrap().contains("101 frames"));
    }

    #[test]
    fn eval_multi_statement_script_combines_outputs() {
        let cap = demo_capture();
        let env = call_eval(Some(&cap), "summary() | protocols()");
        assert_ok(&env);
        let text = env["text"].as_str().unwrap();
        assert!(text.contains("101 frames"));
        assert!(text.contains("protocols:"));
        assert!(env["data"]["outputs"].is_array());
    }

    #[test]
    fn eval_inline_schema_define_still_works() {
        let cap = demo_capture();
        let schema = r#"{"name":"myproto","label":"My Protocol","match":{"ports":[9999],"proto":"udp"},"fields":[{"name":"myproto.type","label":"Type","offset":0,"size":2,"endian":"big","type":"u16"}]}"#;
        let script = format!("define(schema='{}') | summary()", schema);
        let env = call_eval(Some(&cap), &script);
        assert_ok(&env);
        assert!(env["text"].as_str().unwrap().contains("101 frames"));
    }

    #[test]
    fn eval_inline_pem_default_key_does_not_break_open_bytes() {
        // Exercises load_key_spec's inline-PEM branch through open_bytes via a
        // session-level default key: no filesystem access involved.
        let cap = demo_capture();
        let mut session = sharkpipe_lang::Session::new();
        session.set_default_key(Some(
            "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n"
                .to_string(),
        ));
        session.open_bytes("capture", &cap).expect("open_bytes ok");
        let out = session.eval("summary()", false).expect("summary ok");
        assert!(out.text.contains("101 frames"));

        // A path-shaped default key is rejected with a clear error (no panic);
        // on wasm that message explains file paths are unavailable.
        let mut session = sharkpipe_lang::Session::new();
        session.set_default_key(Some("no-such-key-file.pem".to_string()));
        let err = session.open_bytes("capture", &cap).unwrap_err().to_string();
        assert!(err.contains("no-such-key-file.pem"), "error: {}", err);
    }

    #[test]
    fn eval_filter_error_returns_error_envelope() {
        let cap = demo_capture();
        let env = call_eval(Some(&cap), "filter(\"bogus field ==\")");
        assert_err(&env);
    }

    #[test]
    fn eval_garbage_input_returns_error_envelope() {
        let garbage = b"this is not a pcap or pcapng file at all";
        let env = call_eval(Some(garbage), "summary()");
        assert_err(&env);
    }

    #[test]
    fn eval_no_capture_summary_fails_gracefully() {
        let env = call_eval(None, "summary()");
        assert_err(&env);
        // Empty script with no capture defaults to summary() → still a clean error.
        let env = call_eval(None, "");
        assert_err(&env);
    }

    #[test]
    fn eval_open_path_in_script_fails_cleanly() {
        let env = call_eval(None, "open(\"demo.pcapng\")");
        assert_err(&env);
        // On wasm the error names the limitation; on native it is an IO error.
        let msg = env["error"].as_str().unwrap();
        assert!(
            msg.contains("open failed") || msg.contains("not available on wasm"),
            "error: {}",
            msg
        );
    }

    #[test]
    fn eval_schema_path_fails_cleanly() {
        let cap = demo_capture();
        let env = call_eval(Some(&cap), "define(schema=\"no-such-schema.json\")");
        assert_err(&env);
    }

    #[test]
    fn eval_rejects_null_pointers_and_bad_utf8() {
        let mut out_len: usize = 0;
        // input_len > 0 with null input_ptr
        let out_ptr = sharkpipe_eval(
            std::ptr::null(),
            16,
            std::ptr::null(),
            0,
            &mut out_len as *mut usize,
        );
        let raw = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        sharkpipe_free(out_ptr, out_len);
        let env: Value = serde_json::from_slice(&raw).unwrap();
        assert_err(&env);

        // script_len > 0 with null script_ptr
        let mut out_len: usize = 0;
        let out_ptr = sharkpipe_eval(
            std::ptr::null(),
            0,
            std::ptr::null(),
            8,
            &mut out_len as *mut usize,
        );
        let raw = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        sharkpipe_free(out_ptr, out_len);
        let env: Value = serde_json::from_slice(&raw).unwrap();
        assert_err(&env);

        // Invalid UTF-8 script bytes
        let bad = [0xFFu8, 0xFE, 0xFD];
        let script_ptr = sharkpipe_alloc(bad.len());
        unsafe { std::ptr::copy_nonoverlapping(bad.as_ptr(), script_ptr, bad.len()) };
        let mut out_len: usize = 0;
        let out_ptr = sharkpipe_eval(
            std::ptr::null(),
            0,
            script_ptr,
            bad.len(),
            &mut out_len as *mut usize,
        );
        let raw = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        sharkpipe_free(out_ptr, out_len);
        sharkpipe_free(script_ptr, bad.len());
        let env: Value = serde_json::from_slice(&raw).unwrap();
        assert_err(&env);
    }

    #[test]
    fn eval_null_out_len_ptr_still_returns_envelope() {
        let ptr = sharkpipe_eval(std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null_mut());
        assert!(!ptr.is_null());
        // Envelope is fixed-size only up to the error message; scan for the
        // closing brace of the small ASCII envelope.
        let msg = b"{\"ok\":false,\"text\":\"\",\"data\":null,\"error\":\"statement 1 (summary): no capture loaded; run open(path) first\"}";
        let got = unsafe { std::slice::from_raw_parts(ptr, msg.len()) };
        assert_eq!(got, msg);
        sharkpipe_free(ptr, msg.len());
    }

    #[test]
    fn envelope_is_compact_with_fixed_key_order() {
        let cap = demo_capture();
        let env_bytes = {
            let in_ptr = sharkpipe_alloc(cap.len());
            unsafe { std::ptr::copy_nonoverlapping(cap.as_ptr(), in_ptr, cap.len()) };
            let script = b"summary()";
            let script_ptr = sharkpipe_alloc(script.len());
            unsafe { std::ptr::copy_nonoverlapping(script.as_ptr(), script_ptr, script.len()) };
            let mut out_len: usize = 0;
            let out_ptr = sharkpipe_eval(
                in_ptr,
                cap.len(),
                script_ptr,
                script.len(),
                &mut out_len as *mut usize,
            );
            let raw = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
            sharkpipe_free(out_ptr, out_len);
            sharkpipe_free(in_ptr, cap.len());
            sharkpipe_free(script_ptr, script.len());
            raw
        };
        let s = std::str::from_utf8(&env_bytes).unwrap();
        assert!(s.starts_with("{\"ok\":true,\"text\":\""), "start: {}", &s[..40.min(s.len())]);
        assert!(s.contains("\",\"data\":{"));
        assert!(s.ends_with(",\"error\":null}"), "end: {}", &s[s.len().saturating_sub(40)..]);
        assert!(!s.contains('\n'), "envelope is compact (no newlines)");
    }

    #[test]
    fn open_bytes_state_matches_dsl_open_semantics() {
        let cap = demo_capture();
        let mut session = sharkpipe_lang::Session::new();
        session.open_bytes("capture", &cap).unwrap();
        // Selection applies then resets on a fresh open_bytes.
        session.eval("filter(\"tcp\")", false).unwrap();
        let out = session.eval("summary()", false).unwrap();
        assert!(out.text.contains("101 frames"));
        session.open_bytes("capture", &cap).unwrap();
        let sel = session.eval("summary()", false).unwrap();
        assert_eq!(sel.data["frames"], 101);

        // Garbage bytes → error, session keeps no capture.
        let mut session = sharkpipe_lang::Session::new();
        let err = session.open_bytes("capture", b"garbage").unwrap_err().to_string();
        assert!(err.contains("open failed"), "error: {}", err);
        let err = session.eval("summary()", false).unwrap_err().to_string();
        assert!(err.contains("no capture loaded"), "error: {}", err);
    }

    #[test]
    fn eval_repeated_calls_do_not_leak_handles_or_crash() {
        let cap = demo_capture();
        for i in 0..5 {
            let script = if i % 2 == 0 { "summary()" } else { "summary() | protocols()" };
            let env = call_eval(Some(&cap), script);
            assert_ok(&env);
        }
    }
}
