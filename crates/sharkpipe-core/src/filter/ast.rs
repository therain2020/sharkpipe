//! AST and token types for the display-filter engine.

use regex::Regex;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub enum TokenKind {
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Or,
    And,
    Not,
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    Tilde,
    Contains,
    Matches,
    In,
    Int(u64),
    Float(f64),
    Str(String),
    Bool(bool),
    Ip(IpAddr),
    Mac(String),
    Ident(String),
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub pos: usize,
}

#[derive(Debug, Clone)]
pub enum Literal {
    Int(u64),
    Float(f64),
    Str(String),
    Bool(bool),
    Ip(IpAddr),
    /// Lowercase-normalized MAC address.
    Mac(String),
    /// Pre-compiled regex for `matches` / `~`.
    Regex { re: Regex },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    Contains,
    Matches,
    In,
}

impl CmpOp {
    pub fn symbol(&self) -> &'static str {
        match self {
            CmpOp::Eq => "==",
            CmpOp::Ne => "!=",
            CmpOp::Lt => "<",
            CmpOp::Gt => ">",
            CmpOp::Le => "<=",
            CmpOp::Ge => ">=",
            CmpOp::Contains => "contains",
            CmpOp::Matches => "matches",
            CmpOp::In => "in",
        }
    }
}

#[derive(Debug, Clone)]
pub enum Operand {
    Literal(Literal),
    Set(Vec<Literal>),
    Field(String),
}

#[derive(Debug, Clone)]
pub enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    /// Bare protocol name: the packet contains this protocol layer.
    Protocol(String),
    /// Bare field name: the field exists at least once in the packet.
    FieldExists(String),
    Compare {
        field: String,
        op: CmpOp,
        operand: Operand,
    },
}
