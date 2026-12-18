//! Wireshark-compatible display filter subset (lexer, parser, evaluator).
//!
//! Grammar:
//! ```text
//! expr      := or
//! or        := and (("||" | "or") and)*
//! and       := unary (("&&" | "and") unary)*
//! unary     := ("!" | "not") unary | primary
//! primary   := "(" expr ")" | comparison_or_predicate
//! comparison_or_predicate := atom [ binop operand ]
//! operand   := literal | value_set | field_name
//! value_set := "{" literal ( ","? literal )* "}"
//! binop     := "==" | "!=" | "<" | ">" | "<=" | ">=" | "contains" | "matches" | "~" | "in"
//! ```

mod ast;
mod eval;
mod lexer;
mod parser;

use crate::types::Packet;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq)]
pub enum FilterError {
    #[error("parse error at position {position}: {message}")]
    Parse { message: String, position: usize },
    #[error("unknown field: {name}")]
    UnknownField { name: String },
}

#[derive(Debug, Clone)]
pub struct CompiledFilter {
    source: String,
    expr: ast::Expr,
}

impl CompiledFilter {
    pub fn compile(expr: &str) -> Result<CompiledFilter, FilterError> {
        if expr.trim().is_empty() {
            return Err(FilterError::Parse {
                message: "empty expression".to_string(),
                position: 0,
            });
        }
        let tokens = lexer::lex(expr)?;
        let parsed = parser::parse(tokens)?;
        Ok(CompiledFilter {
            source: expr.to_string(),
            expr: parsed,
        })
    }

    pub fn matches(&self, packet: &Packet) -> bool {
        eval::eval(&self.expr, packet)
    }

    pub fn source(&self) -> &str {
        &self.source
    }
}
