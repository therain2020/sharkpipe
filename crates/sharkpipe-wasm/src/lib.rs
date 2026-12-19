//! sharkpipe-wasm — bare C ABI over the sharkpipe kernel for browsers and Node.
//! Stub scaffolded for v0.6 M36; the full C ABI and JS glue land with M36.

use std::alloc::{alloc, dealloc, Layout};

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

/// Evaluate `script` against capture bytes; returns a JSON envelope
/// `{ok, text, data, error}` allocated with `sharkpipe_alloc` and length
/// written to `out_len_ptr`. The caller must `sharkpipe_free` the result.
#[no_mangle]
pub extern "C" fn sharkpipe_eval(
    _input_ptr: *const u8,
    _input_len: usize,
    _script_ptr: *const u8,
    _script_len: usize,
    out_len_ptr: *mut usize,
) -> *mut u8 {
    let msg = br#"{"ok":false,"text":"","data":null,"error":"sharkpipe_eval not implemented yet (M36)"}"#;
    let out = sharkpipe_alloc(msg.len());
    if !out.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(msg.as_ptr(), out, msg.len()) };
    }
    if !out_len_ptr.is_null() {
        unsafe { *out_len_ptr = msg.len() };
    }
    out
}
