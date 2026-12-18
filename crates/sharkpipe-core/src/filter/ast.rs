//! AST and token types for the display-filter engine.

use regex::Regex;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub enum TokenKind {
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Colon,
    Minus,
    /// `..` range separator inside a value set (`80..443`).
    Range,
    Or,
    And,
    Not,
    BitAnd,
    BitOr,
    BitXor,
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
    /// String literal that fits in UTF-8 (all `\xNN` escapes were < 0x80).
    Str(String),
    /// String literal containing `\xNN` escapes >= 0x80; carried as raw bytes.
    Bytes(Vec<u8>),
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
    /// Raw byte literal (from `\xNN` escapes or hex byte strings).
    Bytes(Vec<u8>),
    Bool(bool),
    Ip(IpAddr),
    /// Lowercase-normalized MAC address.
    Mac(String),
    /// Pre-compiled regex for `matches` / `~` (case-insensitive by default).
    Regex { re: Regex },
}

/// One entry of a value set: a single literal or an inclusive range `lo..hi`.
#[derive(Debug, Clone)]
pub enum SetItem {
    Single(Literal),
    Range(Literal, Literal),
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
    Set(Vec<SetItem>),
    Field(String),
}

/// Subscript / slice on a field:
/// - `field[i]` — occurrence selector for multi-valued fields; for a single
///   Str/Bytes field it selects the i-th char (Str) / byte (Bytes).
/// - `field[start:stop]` — char slice (Str) / byte slice (Bytes). Bounds are
///   clamped; negative values count from the end; omitted bounds mean 0 / len.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Slice {
    Index(i64),
    Range(Option<i64>, Option<i64>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuncKind {
    Len,
    Upper,
    Lower,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitOp {
    And,
    Or,
    Xor,
}

/// Value-producing sub-expression (operand of a comparison or bitwise op).
#[derive(Debug, Clone)]
pub enum ValueExpr {
    Field {
        name: String,
        slice: Option<Slice>,
    },
    Literal(Literal),
    Bit(BitOp, Box<ValueExpr>, Box<ValueExpr>),
    Func {
        kind: FuncKind,
        arg: Box<ValueExpr>,
    },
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
    /// Value expression used as a boolean predicate (non-zero/truthy).
    Truthy(ValueExpr),
    Compare {
        lhs: ValueExpr,
        op: CmpOp,
        rhs: Operand,
    },
    /// `frame contains "..."` / `frame matches "..."`: search every field of
    /// every layer (the packet model carries no raw frame buffer).
    FrameSearch { op: CmpOp, rhs: Operand },
}
