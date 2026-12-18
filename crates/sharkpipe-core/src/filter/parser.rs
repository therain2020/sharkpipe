//! Recursive-descent parser + compile-time validation.
//!
//! Precedence (highest to lowest), matching Wireshark dfilter:
//! ```text
//! ()                         grouping
//! ! / not                    boolean negation (applies to the following predicate)
//! & ^ |                      bitwise AND / XOR / OR (binds tighter than comparison)
//! == != < > <= >= eq ne lt gt le ge contains matches ~ in
//! && / and
//! || / or
//! ```
//! Value expressions (fields, slices, `len()/upper()/lower()`, literals, and
//! bitwise combinations of them) are parsed before comparison operators are
//! looked for, so `tcp.flags & 0x02 == 2` means `(tcp.flags & 0x02) == 2` and
//! a bare bitwise expression (or function call) is a truthiness predicate.

use super::ast::{
    BitOp, CmpOp, Expr, FuncKind, Literal, Operand, SetItem, Slice, Token, TokenKind,
    ValueExpr,
};
use super::FilterError;
use crate::catalog;
use regex::Regex;

fn parse_err(message: impl Into<String>, position: usize) -> FilterError {
    FilterError::Parse {
        message: message.into(),
        position,
    }
}

fn to_cmpop(kind: &TokenKind) -> Option<CmpOp> {
    match kind {
        TokenKind::Eq => Some(CmpOp::Eq),
        TokenKind::Ne => Some(CmpOp::Ne),
        TokenKind::Lt => Some(CmpOp::Lt),
        TokenKind::Gt => Some(CmpOp::Gt),
        TokenKind::Le => Some(CmpOp::Le),
        TokenKind::Ge => Some(CmpOp::Ge),
        TokenKind::Tilde => Some(CmpOp::Matches),
        TokenKind::Contains => Some(CmpOp::Contains),
        TokenKind::Matches => Some(CmpOp::Matches),
        TokenKind::In => Some(CmpOp::In),
        _ => None,
    }
}

fn describe(kind: &TokenKind) -> String {
    match kind {
        TokenKind::LParen => "'('".to_string(),
        TokenKind::RParen => "')'".to_string(),
        TokenKind::LBracket => "'['".to_string(),
        TokenKind::RBracket => "']'".to_string(),
        TokenKind::LBrace => "'{'".to_string(),
        TokenKind::RBrace => "'}'".to_string(),
        TokenKind::Comma => "','".to_string(),
        TokenKind::Colon => "':'".to_string(),
        TokenKind::Minus => "'-'".to_string(),
        TokenKind::Range => "'..'".to_string(),
        TokenKind::Or => "'||'".to_string(),
        TokenKind::And => "'&&'".to_string(),
        TokenKind::Not => "'!'".to_string(),
        TokenKind::BitAnd => "'&'".to_string(),
        TokenKind::BitOr => "'|'".to_string(),
        TokenKind::BitXor => "'^'".to_string(),
        TokenKind::Eq => "'=='".to_string(),
        TokenKind::Ne => "'!='".to_string(),
        TokenKind::Lt => "'<'".to_string(),
        TokenKind::Gt => "'>'".to_string(),
        TokenKind::Le => "'<='".to_string(),
        TokenKind::Ge => "'>='".to_string(),
        TokenKind::Tilde => "'~'".to_string(),
        TokenKind::Contains => "'contains'".to_string(),
        TokenKind::Matches => "'matches'".to_string(),
        TokenKind::In => "'in'".to_string(),
        TokenKind::Int(n) => format!("number {}", n),
        TokenKind::Float(f) => format!("number {}", f),
        TokenKind::Str(_) => "string literal".to_string(),
        TokenKind::Bytes(_) => "byte string literal".to_string(),
        TokenKind::Bool(b) => format!("'{}'", b),
        TokenKind::Ip(ip) => format!("address {}", ip),
        TokenKind::Mac(m) => format!("address {}", m),
        TokenKind::Ident(s) => format!("'{}'", s),
        TokenKind::Eof => "end of expression".to_string(),
    }
}

/// All catalog field names (for suggestions).
fn catalog_field_names() -> impl Iterator<Item = &'static str> {
    catalog::PROTOCOLS
        .iter()
        .flat_map(|p| p.fields.iter().map(|f| f.name))
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            cur[j + 1] = (prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// Suggest the closest known field name (same protocol prefix, edit distance <= 2).
pub(super) fn suggest_field(name: &str, extra: &[String]) -> Option<String> {
    let prefix = name.split('.').next().unwrap_or(name);
    let mut best: Option<(usize, String)> = None;
    let mut candidates: Vec<&str> = catalog_field_names().collect();
    candidates.extend(extra.iter().filter(|e| e.contains('.')).map(|e| e.as_str()));
    for cand in candidates {
        let cand_prefix = cand.split('.').next().unwrap_or(cand);
        if !cand_prefix.eq_ignore_ascii_case(prefix) {
            continue;
        }
        let dist = levenshtein(name, cand);
        if dist <= 2 {
            match &best {
                Some((d, _)) if *d <= dist => {}
                _ => best = Some((dist, cand.to_string())),
            }
        }
    }
    best.map(|(_, s)| s)
}

fn unknown_field_error(name: String, extra: &[String]) -> FilterError {
    match suggest_field(&name, extra) {
        Some(suggestion) => FilterError::UnknownFieldWithSuggestion { name, suggestion },
        None => FilterError::UnknownField { name },
    }
}

struct Parser<'a> {
    tokens: Vec<Token>,
    idx: usize,
    extra: &'a [String],
}

pub fn parse(tokens: Vec<Token>, extra: &[String]) -> Result<Expr, FilterError> {
    if tokens.len() <= 1 {
        // Only the EOF sentinel: empty expression.
        let pos = tokens.first().map(|t| t.pos).unwrap_or(0);
        return Err(parse_err("empty expression", pos));
    }
    let mut p = Parser {
        tokens,
        idx: 0,
        extra,
    };
    let expr = p.parse_or()?;
    let tok = p.peek().clone();
    if !matches!(tok.kind, TokenKind::Eof) {
        return Err(parse_err(
            format!("unexpected token {}", describe(&tok.kind)),
            tok.pos,
        ));
    }
    Ok(expr)
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &Token {
        &self.tokens[self.idx.min(self.tokens.len() - 1)]
    }

    fn peek_at(&self, offset: usize) -> &Token {
        let i = (self.idx + offset).min(self.tokens.len() - 1);
        &self.tokens[i]
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.idx < self.tokens.len() - 1 {
            self.idx += 1;
        }
        tok
    }

    // ----- validation helpers ------------------------------------------------

    fn field_known(&self, name: &str) -> bool {
        catalog::is_known_field(name) || self.extra.iter().any(|e| e == name)
    }

    /// Resolve a bare identifier to a canonical protocol abbrev.
    fn resolve_protocol(&self, name: &str) -> Option<String> {
        if catalog::is_known_protocol(name) {
            return Some(name.to_string());
        }
        let lower = name.to_ascii_lowercase();
        if catalog::is_known_protocol(&lower) {
            return Some(lower);
        }
        // Extra (schema-defined) protocol names: exact match, non-dotted only.
        for e in self.extra {
            if !e.contains('.') && e.eq_ignore_ascii_case(name) {
                return Some(e.clone());
            }
        }
        None
    }

    fn check_field(&self, name: &str) -> Result<(), FilterError> {
        if self.field_known(name) {
            Ok(())
        } else {
            Err(unknown_field_error(name.to_string(), self.extra))
        }
    }

    // ----- boolean expression levels ----------------------------------------

    fn parse_or(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek().kind, TokenKind::Or) {
            self.advance();
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.parse_not()?;
        while matches!(self.peek().kind, TokenKind::And) {
            self.advance();
            let right = self.parse_not()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, FilterError> {
        if matches!(self.peek().kind, TokenKind::Not) {
            self.advance();
            let inner = self.parse_not()?;
            Ok(Expr::Not(Box::new(inner)))
        } else {
            self.parse_cmp()
        }
    }

    fn parse_cmp(&mut self) -> Result<Expr, FilterError> {
        let tok = self.peek().clone();
        match &tok.kind {
            TokenKind::LParen => {
                self.advance();
                let inner = self.parse_or()?;
                let next = self.peek().clone();
                if !matches!(next.kind, TokenKind::RParen) {
                    return Err(parse_err(
                        format!("expected ')', found {}", describe(&next.kind)),
                        next.pos,
                    ));
                }
                self.advance();
                // `(value_expr) == x` / `(value_expr) & mask`: continue as a
                // value expression if a value operator follows the group.
                let is_value_op = to_cmpop(&self.peek().kind).is_some()
                    || matches!(
                        self.peek().kind,
                        TokenKind::BitAnd | TokenKind::BitOr | TokenKind::BitXor
                    );
                if is_value_op {
                    let ve = expr_to_value(inner)?;
                    let ve = self.parse_value_cont(ve, 0)?;
                    self.finish_cmp(ve)
                } else {
                    Ok(inner)
                }
            }
            TokenKind::Ident(name) if !name.contains('.') && !name.starts_with('_') => {
                // Could be a function call (`len(...)`) or a bare protocol.
                if matches!(self.peek_at(1).kind, TokenKind::LParen) {
                    let ve = self.parse_value_expr()?;
                    self.finish_cmp(ve)
                } else {
                    self.parse_protocol_or_frame(&tok)
                }
            }
            TokenKind::Ident(_) => {
                let ve = self.parse_value_expr()?;
                self.finish_cmp(ve)
            }
            TokenKind::Int(_)
            | TokenKind::Float(_)
            | TokenKind::Str(_)
            | TokenKind::Bytes(_)
            | TokenKind::Bool(_)
            | TokenKind::Ip(_)
            | TokenKind::Mac(_) => {
                let ve = self.parse_value_expr()?;
                self.finish_cmp(ve)
            }
            TokenKind::Eof => Err(parse_err("unexpected end of expression", tok.pos)),
            other => Err(parse_err(
                format!(
                    "expected field or protocol name, found {}",
                    describe(other)
                ),
                tok.pos,
            )),
        }
    }

    /// Bare identifier: protocol presence, or `frame contains/matches ...`.
    fn parse_protocol_or_frame(&mut self, tok: &Token) -> Result<Expr, FilterError> {
        let name = match &tok.kind {
            TokenKind::Ident(s) => s.clone(),
            _ => unreachable!("parse_protocol_or_frame called on non-ident"),
        };
        let pos = tok.pos;
        self.advance();
        let Some(proto) = self.resolve_protocol(&name) else {
            return Err(parse_err(format!("unknown protocol: {name}"), pos));
        };
        let next = self.peek().clone();
        if let Some(op) = to_cmpop(&next.kind) {
            if proto == "frame" && matches!(op, CmpOp::Contains | CmpOp::Matches) {
                self.advance();
                let rhs = self.parse_operand(op, next.pos)?;
                return match rhs {
                    Operand::Literal(_) => Ok(Expr::FrameSearch { op, rhs }),
                    _ => Err(parse_err(
                        "'frame contains/matches' requires a single literal",
                        next.pos,
                    )),
                };
            }
            return Err(parse_err("protocol name cannot be compared", next.pos));
        }
        if matches!(
            next.kind,
            TokenKind::BitAnd | TokenKind::BitOr | TokenKind::BitXor
        ) {
            return Err(parse_err(
                format!("protocol name cannot be used with bitwise operators: {name}"),
                next.pos,
            ));
        }
        Ok(Expr::Protocol(proto))
    }

    /// Complete a comparison: parse operator + operand, or turn a bare value
    /// expression into a predicate (`FieldExists` for plain fields, truthiness
    /// otherwise).
    fn finish_cmp(&mut self, lhs: ValueExpr) -> Result<Expr, FilterError> {
        let op_tok = self.peek().clone();
        let Some(op) = to_cmpop(&op_tok.kind) else {
            return Ok(match lhs {
                ValueExpr::Field { name, slice: None } => Expr::FieldExists(name),
                other => Expr::Truthy(other),
            });
        };
        self.advance();
        let rhs = self.parse_operand(op, op_tok.pos)?;
        Ok(Expr::Compare { lhs, op, rhs })
    }

    // ----- value expressions -------------------------------------------------

    /// Full value expression including bitwise operators.
    fn parse_value_expr(&mut self) -> Result<ValueExpr, FilterError> {
        let atom = self.parse_value_atom()?;
        self.parse_value_cont(atom, 0)
    }

    /// Precedence-climbing continuation: `&` (3) > `^` (2) > `|` (1).
    fn parse_value_cont(
        &mut self,
        mut lhs: ValueExpr,
        min_prec: u8,
    ) -> Result<ValueExpr, FilterError> {
        loop {
            let (prec, op) = match self.peek().kind {
                TokenKind::BitAnd => (3u8, BitOp::And),
                TokenKind::BitXor => (2, BitOp::Xor),
                TokenKind::BitOr => (1, BitOp::Or),
                _ => break,
            };
            if prec < min_prec {
                break;
            }
            let op_tok = self.advance();
            let rhs_atom = self.parse_value_atom()?;
            let rhs = self.parse_value_cont(rhs_atom, prec + 1)?;
            check_bitwise_types(&lhs, &rhs, op_tok.pos)?;
            lhs = ValueExpr::Bit(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_value_atom(&mut self) -> Result<ValueExpr, FilterError> {
        let tok = self.peek().clone();
        match &tok.kind {
            TokenKind::Ident(name) => {
                let name = name.clone();
                let pos = tok.pos;
                if !name.contains('.') {
                    if matches!(self.peek_at(1).kind, TokenKind::LParen) {
                        return self.parse_function();
                    }
                    return Err(parse_err(
                        format!("expected field name, found '{}'", name),
                        pos,
                    ));
                }
                self.advance();
                self.check_field(&name)?;
                let slice = if matches!(self.peek().kind, TokenKind::LBracket) {
                    Some(self.parse_slice()?)
                } else {
                    None
                };
                Ok(ValueExpr::Field { name, slice })
            }
            TokenKind::Int(_)
            | TokenKind::Float(_)
            | TokenKind::Str(_)
            | TokenKind::Bytes(_)
            | TokenKind::Bool(_)
            | TokenKind::Ip(_)
            | TokenKind::Mac(_) => {
                let lit = self.parse_literal()?;
                Ok(ValueExpr::Literal(lit))
            }
            TokenKind::LParen => {
                self.advance();
                let inner = self.parse_or()?;
                let next = self.peek().clone();
                if !matches!(next.kind, TokenKind::RParen) {
                    return Err(parse_err(
                        format!("expected ')', found {}", describe(&next.kind)),
                        next.pos,
                    ));
                }
                self.advance();
                expr_to_value(inner)
            }
            TokenKind::Eof => Err(parse_err("unexpected end of expression", tok.pos)),
            other => Err(parse_err(
                format!(
                    "expected field name or literal, found {}",
                    describe(other)
                ),
                tok.pos,
            )),
        }
    }

    fn parse_function(&mut self) -> Result<ValueExpr, FilterError> {
        let tok = self.advance();
        let name = match &tok.kind {
            TokenKind::Ident(s) => s.clone(),
            _ => unreachable!("parse_function called on non-ident"),
        };
        let pos = tok.pos;
        let kind = match name.to_ascii_lowercase().as_str() {
            "len" => FuncKind::Len,
            "upper" => FuncKind::Upper,
            "lower" => FuncKind::Lower,
            _ => {
                return Err(parse_err(
                    format!("unknown function: {name} (supported: len, upper, lower)"),
                    pos,
                ))
            }
        };
        // consume '('
        self.advance();
        let arg = self.parse_value_expr()?;
        let next = self.peek().clone();
        if !matches!(next.kind, TokenKind::RParen) {
            return Err(parse_err(
                format!("expected ')' after function argument, found {}", describe(&next.kind)),
                next.pos,
            ));
        }
        self.advance();
        Ok(ValueExpr::Func {
            kind,
            arg: Box::new(arg),
        })
    }

    fn parse_slice(&mut self) -> Result<Slice, FilterError> {
        let open = self.advance(); // '['
        let mut start: Option<i64> = None;
        if !matches!(self.peek().kind, TokenKind::Colon | TokenKind::RBracket) {
            start = Some(self.parse_signed_int()?);
        }
        if matches!(self.peek().kind, TokenKind::Colon) {
            self.advance();
            let stop = if matches!(self.peek().kind, TokenKind::RBracket) {
                None
            } else {
                Some(self.parse_signed_int()?)
            };
            let next = self.peek().clone();
            if !matches!(next.kind, TokenKind::RBracket) {
                return Err(parse_err(
                    format!("expected ']' in slice, found {}", describe(&next.kind)),
                    next.pos,
                ));
            }
            self.advance();
            Ok(Slice::Range(start, stop))
        } else {
            let next = self.peek().clone();
            if !matches!(next.kind, TokenKind::RBracket) {
                return Err(parse_err(
                    format!("expected ']' in subscript, found {}", describe(&next.kind)),
                    next.pos,
                ));
            }
            self.advance();
            match start {
                Some(i) => Ok(Slice::Index(i)),
                None => Err(parse_err("empty subscript", open.pos)),
            }
        }
    }

    fn parse_signed_int(&mut self) -> Result<i64, FilterError> {
        let mut neg = false;
        if matches!(self.peek().kind, TokenKind::Minus) {
            self.advance();
            neg = true;
        }
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(n) => {
                self.advance();
                if neg {
                    if n > i64::MAX as u64 + 1 {
                        return Err(parse_err("subscript index out of range", tok.pos));
                    }
                    if n == i64::MAX as u64 + 1 {
                        Ok(i64::MIN)
                    } else {
                        Ok(-(n as i64))
                    }
                } else {
                    if n > i64::MAX as u64 {
                        return Err(parse_err("subscript index out of range", tok.pos));
                    }
                    Ok(n as i64)
                }
            }
            other => Err(parse_err(
                format!("expected integer in subscript, found {}", describe(&other)),
                tok.pos,
            )),
        }
    }

    // ----- operands ----------------------------------------------------------

    fn parse_operand(&mut self, op: CmpOp, op_pos: usize) -> Result<Operand, FilterError> {
        let tok = self.peek().clone();
        match &tok.kind {
            TokenKind::LBrace => {
                self.advance();
                let open_pos = tok.pos;
                let mut items: Vec<SetItem> = Vec::new();
                loop {
                    match &self.peek().kind {
                        TokenKind::RBrace => {
                            self.advance();
                            break;
                        }
                        TokenKind::Eof => {
                            return Err(parse_err("unterminated value set", open_pos));
                        }
                        _ => {
                            let lo_pos = self.peek().pos;
                            let lit = self.parse_literal()?;
                            if matches!(self.peek().kind, TokenKind::Range) {
                                self.advance();
                                let hi = self.parse_literal()?;
                                if !matches!(
                                    (&lit, &hi),
                                    (Literal::Int(_), Literal::Int(_))
                                        | (Literal::Float(_), Literal::Float(_))
                                        | (Literal::Int(_), Literal::Float(_))
                                        | (Literal::Float(_), Literal::Int(_))
                                ) {
                                    return Err(parse_err(
                                        "range bounds must be numeric",
                                        lo_pos,
                                    ));
                                }
                                items.push(SetItem::Range(lit, hi));
                            } else {
                                items.push(SetItem::Single(lit));
                            }
                            if matches!(self.peek().kind, TokenKind::Comma) {
                                self.advance();
                            }
                        }
                    }
                }
                if items.is_empty() {
                    return Err(parse_err("empty value set", open_pos));
                }
                if !matches!(op, CmpOp::Eq | CmpOp::Ne | CmpOp::In) {
                    return Err(parse_err(
                        format!("value set is not allowed with '{}'", op.symbol()),
                        op_pos,
                    ));
                }
                Ok(Operand::Set(items))
            }
            TokenKind::Int(_)
            | TokenKind::Float(_)
            | TokenKind::Str(_)
            | TokenKind::Bytes(_)
            | TokenKind::Bool(_)
            | TokenKind::Ip(_)
            | TokenKind::Mac(_) => {
                let lit_pos = tok.pos;
                let lit = self.parse_literal()?;
                match op {
                    CmpOp::In => Err(parse_err("'in' requires a value set", lit_pos)),
                    CmpOp::Matches => {
                        let pattern = match lit {
                            Literal::Str(s) => s,
                            Literal::Bytes(b) => String::from_utf8_lossy(&b).into_owned(),
                            _ => {
                                return Err(parse_err(
                                    "'matches' requires a string literal",
                                    lit_pos,
                                ))
                            }
                        };
                        let re = compile_regex(&pattern).map_err(|e| {
                            parse_err(format!("invalid regex: {e}"), lit_pos)
                        })?;
                        Ok(Operand::Literal(Literal::Regex { re }))
                    }
                    _ => Ok(Operand::Literal(lit)),
                }
            }
            TokenKind::Ident(name) => {
                let name = name.clone();
                let pos = tok.pos;
                self.advance();
                if name.contains('.') {
                    self.check_field(&name)?;
                    match op {
                        CmpOp::Contains | CmpOp::Matches | CmpOp::In => Err(parse_err(
                            format!("operator '{}' does not support a field operand", op.symbol()),
                            pos,
                        )),
                        _ => Ok(Operand::Field(name)),
                    }
                } else if self.resolve_protocol(&name).is_some() {
                    Err(parse_err(
                        format!("protocol name cannot be used as operand: {name}"),
                        pos,
                    ))
                } else {
                    Err(parse_err(format!("unknown protocol: {name}"), pos))
                }
            }
            TokenKind::Eof => Err(parse_err(
                "expected operand after operator, found end of expression",
                tok.pos,
            )),
            other => Err(parse_err(
                format!(
                    "expected literal, value set, or field name, found {}",
                    describe(other)
                ),
                tok.pos,
            )),
        }
    }

    fn parse_literal(&mut self) -> Result<Literal, FilterError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(n) => {
                self.advance();
                Ok(Literal::Int(n))
            }
            TokenKind::Float(f) => {
                self.advance();
                Ok(Literal::Float(f))
            }
            TokenKind::Str(s) => {
                self.advance();
                Ok(Literal::Str(s))
            }
            TokenKind::Bytes(b) => {
                self.advance();
                Ok(Literal::Bytes(b))
            }
            TokenKind::Bool(b) => {
                self.advance();
                Ok(Literal::Bool(b))
            }
            TokenKind::Ip(ip) => {
                self.advance();
                Ok(Literal::Ip(ip))
            }
            TokenKind::Mac(m) => {
                self.advance();
                Ok(Literal::Mac(m))
            }
            TokenKind::Eof => Err(parse_err("unexpected end of expression", tok.pos)),
            other => Err(parse_err(
                format!("expected literal, found {}", describe(&other)),
                tok.pos,
            )),
        }
    }
}

/// Wireshark-style `matches`: case-insensitive by default; an explicit
/// leading inline flag (`(?i` / `(?-i`) is respected.
fn compile_regex(pattern: &str) -> Result<Regex, String> {
    let src = if pattern.starts_with("(?i") || pattern.starts_with("(?-i") {
        pattern.to_string()
    } else {
        format!("(?i){}", pattern)
    };
    Regex::new(&src).map_err(|e| {
        e.to_string()
            .lines()
            .next()
            .unwrap_or("invalid regex")
            .to_string()
    })
}

/// Convert a grouped boolean expression back into a value expression (used for
/// `(tcp.flags & 0x02) == 2` and `(a & b) & c`).
fn expr_to_value(e: Expr) -> Result<ValueExpr, FilterError> {
    match e {
        Expr::FieldExists(name) => Ok(ValueExpr::Field { name, slice: None }),
        Expr::Truthy(ve) => Ok(ve),
        _ => Err(parse_err(
            "parenthesized boolean expression cannot be used as a value",
            0,
        )),
    }
}

/// Infer whether a value expression is definitely non-integral (for bitwise
/// operator validation). `None` = unknown (extra schema fields) -> allowed.
fn is_non_integral(ve: &ValueExpr) -> Option<bool> {
    match ve {
        ValueExpr::Field { name, slice } => {
            if slice.is_some() {
                // Slices of str/bytes yield str/bytes; numeric fields yield nothing.
                return catalog::field_def(name).and_then(|d| match d.kind {
                    "str" | "bytes" => Some(true),
                    "u64" | "i64" | "f64" => Some(false),
                    _ => None,
                });
            }
            catalog::field_def(name).and_then(|d| match d.kind {
                "u64" | "i64" | "f64" => Some(false),
                "str" | "bytes" | "bool" => Some(true),
                _ => None,
            })
        }
        ValueExpr::Literal(lit) => match lit {
            Literal::Int(_) => Some(false),
            Literal::Float(_) | Literal::Str(_) | Literal::Bytes(_) | Literal::Bool(_)
            | Literal::Ip(_) | Literal::Mac(_) | Literal::Regex { .. } => Some(true),
        },
        ValueExpr::Bit(_, _, _) => Some(false),
        ValueExpr::Func { kind, .. } => match kind {
            FuncKind::Len => Some(false),
            FuncKind::Upper | FuncKind::Lower => Some(true),
        },
    }
}

fn check_bitwise_types(lhs: &ValueExpr, rhs: &ValueExpr, pos: usize) -> Result<(), FilterError> {
    if is_non_integral(lhs) == Some(true) || is_non_integral(rhs) == Some(true) {
        return Err(parse_err(
            "bitwise operators require numeric operands",
            pos,
        ));
    }
    Ok(())
}
