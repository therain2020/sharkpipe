//! Recursive-descent parser + compile-time validation.

use super::ast::{CmpOp, Expr, Literal, Operand, Token, TokenKind};
use crate::catalog;
use super::FilterError;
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
        TokenKind::LBrace => "'{'".to_string(),
        TokenKind::RBrace => "'}'".to_string(),
        TokenKind::Comma => "','".to_string(),
        TokenKind::Or => "'||'".to_string(),
        TokenKind::And => "'&&'".to_string(),
        TokenKind::Not => "'!'".to_string(),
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
        TokenKind::Bool(b) => format!("'{}'", b),
        TokenKind::Ip(ip) => format!("address {}", ip),
        TokenKind::Mac(m) => format!("address {}", m),
        TokenKind::Ident(s) => format!("'{}'", s),
        TokenKind::Eof => "end of expression".to_string(),
    }
}

/// Resolve a bare identifier to a canonical protocol abbrev.
fn resolve_protocol(name: &str) -> Option<String> {
    if catalog::is_known_protocol(name) {
        return Some(name.to_string());
    }
    let lower = name.to_ascii_lowercase();
    if catalog::is_known_protocol(&lower) {
        return Some(lower);
    }
    None
}

pub fn parse(tokens: Vec<Token>) -> Result<Expr, FilterError> {
    if tokens.len() <= 1 {
        // Only the EOF sentinel: empty expression.
        let pos = tokens.first().map(|t| t.pos).unwrap_or(0);
        return Err(parse_err("empty expression", pos));
    }
    let mut p = Parser { tokens, idx: 0 };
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

struct Parser {
    tokens: Vec<Token>,
    idx: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.idx.min(self.tokens.len() - 1)]
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.idx < self.tokens.len() - 1 {
            self.idx += 1;
        }
        tok
    }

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
        let mut left = self.parse_unary()?;
        while matches!(self.peek().kind, TokenKind::And) {
            self.advance();
            let right = self.parse_unary()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, FilterError> {
        if matches!(self.peek().kind, TokenKind::Not) {
            self.advance();
            let inner = self.parse_unary()?;
            Ok(Expr::Not(Box::new(inner)))
        } else {
            self.parse_primary()
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, FilterError> {
        let tok = self.peek().clone();
        match &tok.kind {
            TokenKind::LParen => {
                self.advance();
                let inner = self.parse_or()?;
                let next = self.peek().clone();
                if matches!(next.kind, TokenKind::RParen) {
                    self.advance();
                    Ok(inner)
                } else {
                    Err(parse_err(
                        format!("expected ')', found {}", describe(&next.kind)),
                        next.pos,
                    ))
                }
            }
            TokenKind::Ident(_) => self.parse_comparison(),
            TokenKind::Eof => Err(parse_err(
                "unexpected end of expression",
                tok.pos,
            )),
            other => Err(parse_err(
                format!(
                    "expected field or protocol name, found {}",
                    describe(other)
                ),
                tok.pos,
            )),
        }
    }

    fn parse_comparison(&mut self) -> Result<Expr, FilterError> {
        let tok = self.advance();
        let name = match tok.kind {
            TokenKind::Ident(s) => s,
            _ => unreachable!("parse_comparison called on non-ident"),
        };
        let pos = tok.pos;

        if !name.contains('.') {
            let Some(proto) = resolve_protocol(&name) else {
                return Err(parse_err(format!("unknown protocol: {name}"), pos));
            };
            let next = self.peek();
            if to_cmpop(&next.kind).is_some() {
                return Err(parse_err(
                    "protocol name cannot be compared",
                    next.pos,
                ));
            }
            return Ok(Expr::Protocol(proto));
        }

        if !catalog::is_known_field(&name) {
            return Err(FilterError::UnknownField { name });
        }

        let op_tok = self.peek().clone();
        let Some(op) = to_cmpop(&op_tok.kind) else {
            return Ok(Expr::FieldExists(name));
        };
        self.advance();
        let operand = self.parse_operand(op, op_tok.pos)?;
        Ok(Expr::Compare {
            field: name,
            op,
            operand,
        })
    }

    fn parse_operand(&mut self, op: CmpOp, op_pos: usize) -> Result<Operand, FilterError> {
        let tok = self.peek().clone();
        match &tok.kind {
            TokenKind::LBrace => {
                self.advance();
                let open_pos = tok.pos;
                let mut lits: Vec<Literal> = Vec::new();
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
                            let lit = self.parse_literal()?;
                            lits.push(lit);
                            if matches!(self.peek().kind, TokenKind::Comma) {
                                self.advance();
                            }
                        }
                    }
                }
                if lits.is_empty() {
                    return Err(parse_err("empty value set", open_pos));
                }
                if !matches!(op, CmpOp::Eq | CmpOp::Ne | CmpOp::In) {
                    return Err(parse_err(
                        format!("value set is not allowed with '{}'", op.symbol()),
                        op_pos,
                    ));
                }
                Ok(Operand::Set(lits))
            }
            TokenKind::Int(_)
            | TokenKind::Float(_)
            | TokenKind::Str(_)
            | TokenKind::Bool(_)
            | TokenKind::Ip(_)
            | TokenKind::Mac(_) => {
                let lit_pos = tok.pos;
                let mut lit = self.parse_literal()?;
                match op {
                    CmpOp::In => {
                        return Err(parse_err("'in' requires a value set", lit_pos));
                    }
                    CmpOp::Matches => {
                        let pattern = match lit {
                            Literal::Str(s) => s,
                            _ => {
                                return Err(parse_err(
                                    "'matches' requires a string literal",
                                    lit_pos,
                                ));
                            }
                        };
                        let re = Regex::new(&pattern).map_err(|e| {
                            let first_line = e.to_string();
                            let first_line = first_line.lines().next().unwrap_or("invalid regex");
                            parse_err(format!("invalid regex: {first_line}"), lit_pos)
                        })?;
                        lit = Literal::Regex { re };
                    }
                    _ => {}
                }
                Ok(Operand::Literal(lit))
            }
            TokenKind::Ident(name) => {
                let name = name.clone();
                let pos = tok.pos;
                self.advance();
                if name.contains('.') {
                    if !catalog::is_known_field(&name) {
                        return Err(FilterError::UnknownField { name });
                    }
                    match op {
                        CmpOp::Contains | CmpOp::Matches | CmpOp::In => Err(parse_err(
                            format!("operator '{}' does not support a field operand", op.symbol()),
                            pos,
                        )),
                        _ => Ok(Operand::Field(name)),
                    }
                } else if resolve_protocol(&name).is_some() {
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
