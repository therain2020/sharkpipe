//! Wireshark-compatible display filter subset (lexer, parser, evaluator).
//!
//! Grammar (precedence highest to lowest; matches Wireshark dfilter):
//! ```text
//! expr      := or
//! or        := and (("||" | "or") and)*
//! and       := not (("&&" | "and") not)*
//! not       := ("!" | "not") not | cmp
//! cmp       := "(" expr ")" [ cmp_op operand | bit_op value ] | value [ cmp_op operand ]
//! value     := bit_or
//! bit_or    := bit_xor ("|" bit_xor)*
//! bit_xor   := bit_and ("^" bit_and)*
//! bit_and   := atom ("&" atom)*
//! atom      := "(" expr ")" | field [ slice ] | func "(" value ")" | literal
//! slice     := "[" INT "]" | "[" [INT] ":" [INT] "]"
//! func      := "len" | "upper" | "lower"
//! operand   := literal | value_set | field_name
//! value_set := "{" item ( ","? item )* "}"
//! item      := literal [ ".." literal ]
//! binop     := "==" | "!=" | "<" | ">" | "<=" | ">="
//!            | "eq" | "ne" | "lt" | "gt" | "le" | "ge"
//!            | "contains" | "matches" | "~" | "in"
//! literal   := NUMBER(dec/0x) | STRING("..." / '...', \n \t \r \0 \\ \" \' \xNN)
//!            | IP | MAC | "true" | "false"
//! ```
//!
//! Semantics notes / deviations from tshark:
//! - `matches`/`~` uses the `regex` crate (`is_match`, non-anchored) and is
//!   case-insensitive by default like Wireshark; use a `(?-i)` prefix for
//!   case-sensitive matching.
//! - `tcp.flags & 0x02` is truthy when the masked value is non-zero; `&`/`^`/`|`
//!   bind tighter than comparison operators (`tcp.flags & 0x02 == 2` means
//!   `(tcp.flags & 0x02) == 2`).
//! - `field[i]`: on multi-valued fields selects the i-th occurrence; on a
//!   single-valued Str/Bytes field selects the i-th char / byte. Negative
//!   indices count from the end.
//! - `field[start:stop]`: Python-style char slice (Str, char-based) or byte
//!   slice (Bytes); negative indices from the end, bounds clamped.
//! - `len()` returns char count for Str and byte count for Bytes.
//! - `frame contains "..."` / `frame matches "..."`: the packet model carries
//!   no raw frame buffer, so the search runs over all field values in all
//!   layers (Bytes compared as raw bytes, Str as text).
//! - Absent fields evaluate to false for every operator (including `!=`).
//! - `compile_with_extra_fields(expr, extra)` treats `extra` entries as
//!   additional known names: dotted entries are field names, non-dotted entries
//!   are protocol names (presence checks via the layer protocol string).

mod ast;
mod eval;
mod lexer;
mod parser;

use crate::catalog;
use crate::types::Packet;
use thiserror::Error;

/// Validate a field name for `select(...)` the same way `filter(...)` does:
/// catalog fields plus schema-defined `extra` names are accepted; anything
/// else yields the same error text (including "did you mean" suggestions).
/// Unknown protocol prefixes additionally get a protocol-list hint.
pub fn check_field_name(name: &str, extra: &[String]) -> Result<(), String> {
    if catalog::is_known_field(name) || extra.iter().any(|e| e == name) {
        return Ok(());
    }
    if let Some(suggestion) = parser::suggest_field(name, extra) {
        return Err(format!(
            "unknown field: {} (did you mean {}?)",
            name, suggestion
        ));
    }
    if let Some((prefix, _)) = name.split_once('.') {
        let prefix_known = !prefix.is_empty()
            && (catalog::is_known_protocol(prefix)
                || extra
                    .iter()
                    .any(|e| !e.contains('.') && e.eq_ignore_ascii_case(prefix)));
        if !prefix_known {
            return Err(format!(
                "unknown field: {} (unknown protocol '{}'; run inspect(\"protocols\") for supported protocols)",
                name, prefix
            ));
        }
    }
    Err(format!("unknown field: {}", name))
}

#[derive(Debug, Error, Clone, PartialEq)]
pub enum FilterError {
    #[error("parse error at position {position}: {message}")]
    Parse { message: String, position: usize },
    #[error("unknown field: {name}")]
    UnknownField { name: String },
    #[error("unknown field: {name} (did you mean {suggestion}?)")]
    UnknownFieldWithSuggestion { name: String, suggestion: String },
}

#[derive(Debug, Clone)]
pub struct CompiledFilter {
    source: String,
    expr: ast::Expr,
    /// Extra (schema-defined) field/protocol names the filter was compiled
    /// with; any field from this list disqualifies filter pushdown.
    extra_fields: Vec<String>,
}

impl CompiledFilter {
    pub fn compile(expr: &str) -> Result<CompiledFilter, FilterError> {
        CompiledFilter::compile_with_extra_fields(expr, &[])
    }

    /// Compile with extra field names (e.g. schema-defined) treated as known.
    /// `extra` may contain both field names (`myproto.type`) and protocol names
    /// (`myproto`).
    pub fn compile_with_extra_fields(
        expr: &str,
        extra: &[String],
    ) -> Result<CompiledFilter, FilterError> {
        if expr.trim().is_empty() {
            return Err(FilterError::Parse {
                message: "empty expression".to_string(),
                position: 0,
            });
        }
        let tokens = lexer::lex(expr)?;
        let parsed = parser::parse(tokens, extra)?;
        Ok(CompiledFilter {
            source: expr.to_string(),
            expr: parsed,
            extra_fields: extra.to_vec(),
        })
    }

    pub fn matches(&self, packet: &Packet) -> bool {
        eval::eval(&self.expr, packet)
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// Static analysis of which fields/protocols the filter references.
    ///
    /// `is_l2_l4_only` is true when every referenced field and protocol is
    /// produced by the per-frame pass (L2–L4) or by the post-stream
    /// annotation passes (`frame.*` computed by `tcpstat`, `tcp.analysis.*`)
    /// and can therefore be evaluated without running the stream post-pass.
    ///
    /// Conservative exclusions:
    /// - `frame contains` / `frame matches` search every field of every layer,
    ///   including reassembled application layers.
    /// - `frame.protocols` is recomputed when the stream pass attaches layers.
    /// - Fields compiled via `compile_with_extra_fields` are schema-defined
    ///   (application-level) and never L2–L4.
    pub fn analyze(&self) -> FilterAnalysis {
        use std::collections::BTreeSet;
        let mut fields: BTreeSet<String> = BTreeSet::new();
        let mut protocols: BTreeSet<String> = BTreeSet::new();
        let mut safe = true;
        collect_expr(&self.expr, &mut fields, &mut protocols, &mut safe);
        if fields
            .iter()
            .any(|f| self.extra_fields.iter().any(|e| e == f))
        {
            safe = false;
        }
        FilterAnalysis {
            is_l2_l4_only: safe,
            fields: fields.into_iter().collect(),
            protocols: protocols.into_iter().collect(),
        }
    }
}

/// Protocol prefixes (and bare protocol names) that are produced by the
/// per-frame pass or by post-stream annotations, i.e. unaffected by skipping
/// the stream post-pass.
fn is_l2_l4_protocol(name: &str) -> bool {
    matches!(
        name,
        "frame" | "eth" | "vlan" | "arp" | "ip" | "ipv6" | "ipv6.ext" | "tcp" | "udp" | "icmp"
            | "icmpv6"
    )
}

fn note_field(name: &str, fields: &mut std::collections::BTreeSet<String>, safe: &mut bool) {
    fields.insert(name.to_string());
    let prefix = name.split('.').next().unwrap_or(name);
    if !is_l2_l4_protocol(prefix) || name == "frame.protocols" {
        *safe = false;
    }
}

fn collect_value(
    ve: &ast::ValueExpr,
    fields: &mut std::collections::BTreeSet<String>,
    protocols: &mut std::collections::BTreeSet<String>,
    safe: &mut bool,
) {
    match ve {
        ast::ValueExpr::Field { name, .. } => note_field(name, fields, safe),
        ast::ValueExpr::Literal(_) => {}
        ast::ValueExpr::Bit(_, a, b) => {
            collect_value(a, fields, protocols, safe);
            collect_value(b, fields, protocols, safe);
        }
        ast::ValueExpr::Func { arg, .. } => collect_value(arg, fields, protocols, safe),
    }
}

fn collect_expr(
    e: &ast::Expr,
    fields: &mut std::collections::BTreeSet<String>,
    protocols: &mut std::collections::BTreeSet<String>,
    safe: &mut bool,
) {
    match e {
        ast::Expr::Or(a, b) | ast::Expr::And(a, b) => {
            collect_expr(a, fields, protocols, safe);
            collect_expr(b, fields, protocols, safe);
        }
        ast::Expr::Not(a) => collect_expr(a, fields, protocols, safe),
        ast::Expr::Protocol(p) => {
            protocols.insert(p.clone());
            if !is_l2_l4_protocol(p) {
                *safe = false;
            }
        }
        ast::Expr::FieldExists(name) => note_field(name, fields, safe),
        ast::Expr::Truthy(ve) => collect_value(ve, fields, protocols, safe),
        ast::Expr::Compare { lhs, rhs, .. } => {
            collect_value(lhs, fields, protocols, safe);
            if let ast::Operand::Field(name) = rhs {
                note_field(name, fields, safe);
            }
        }
        ast::Expr::FrameSearch { .. } => {
            // Searches every field of every layer, including reassembled
            // application layers attached by the stream post-pass.
            protocols.insert("frame".to_string());
            *safe = false;
        }
    }
}

/// Result of static filter analysis (used for filter pushdown).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterAnalysis {
    /// True when every referenced field/protocol is L2–L4 only (frame, eth,
    /// vlan, arp, ip, ipv6, ipv6.ext, tcp, udp, icmp, icmpv6), so the stream
    /// post-pass (application protocols) cannot affect the result.
    pub is_l2_l4_only: bool,
    /// Fully-qualified field names referenced by the filter.
    pub fields: Vec<String>,
    /// Protocol names referenced by the filter.
    pub protocols: Vec<String>,
}

impl FilterAnalysis {
    pub fn stub() -> FilterAnalysis {
        FilterAnalysis::default()
    }
}
