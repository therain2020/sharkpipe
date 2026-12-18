//! sharkpipe-lang — Pipe DSL, session, inspect topics, GBNF.
//!
//! The Pipe DSL is a small pipeline language for driving a headless packet
//! analyzer session:
//!
//! ```text
//! open("cap.pcapng") | filter("tcp.dstport == 80") | select(frame, ip.src, info, limit=20)
//! ```

pub mod gbnf;
mod inspect;
mod parse;
mod session;

pub use session::Session;

use serde::Serialize;

/// Uniform result of every evaluated Pipe DSL statement.
#[derive(Debug, Clone, Serialize)]
pub struct Output {
    pub command: String,
    pub text: String,
    pub data: serde_json::Value,
}

#[derive(Debug, thiserror::Error)]
pub enum LangError {
    #[error("parse error: {message}")]
    Parse { message: String, position: usize },
    #[error("filter error: {0}")]
    Filter(String),
    #[error("statement {statement} ({command}): {message}")]
    Eval {
        statement: usize,
        command: String,
        message: String,
    },
    #[error("io error: {0}")]
    Io(String),
    #[error("argument error: {0}")]
    Argument(String),
    #[error("session error: {0}")]
    Tx(String),
}

/// Evaluate a Pipe DSL script against `session` (convenience alias for `session.eval`).
pub fn evaluate_pipe(session: &mut Session, script: &str, strict: bool) -> Result<Output, LangError> {
    session.eval(script, strict)
}
