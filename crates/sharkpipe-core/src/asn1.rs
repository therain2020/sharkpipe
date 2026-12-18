//! ASN.1 module subset loader + BER named decoding (v0.4, M27).
//!
//! Parses a practical subset of ASN.1 module text (SEQUENCE, SET, CHOICE,
//! INTEGER, BOOLEAN, OCTET STRING, OBJECT IDENTIFIER, ENUMERATED, BIT STRING,
//! NULL, SEQUENCE/SET OF, OPTIONAL, DEFAULT, tagged `[APPLICATION n]` / `[n]`
//! with EXPLICIT/IMPLICIT tagging, type references, `--` comments) and decodes
//! BER using `dissect::ber`, producing named fields keyed by dotted paths
//! (`TypeName.fieldName...`).
//!
//! This is intentionally a pragmatic loader for embedded protocol modules
//! (LDAP, SNMPv3, Kerberos), not a complete ASN.1 compiler:
//! - constraints like `(0 .. maxInt)` and `(SIZE (1..64))` are skipped;
//! - `IMPORTS`/`EXPORTS` and value assignments are skipped;
//! - SET fields are decoded order-agnostically, SEQUENCE fields in order;
//! - SEQUENCE OF / SET OF iteration is capped at [`MAX_LIST`] elements and
//!   nesting depth at [`MAX_DEPTH`];
//! - malformed input returns [`Asn1Error`] and never panics.

use crate::dissect::ber::{self, Class, Tag, Tlv};

/// Maximum nesting depth for decoding.
pub const MAX_DEPTH: usize = 16;
/// Maximum number of elements decoded from a SEQUENCE OF / SET OF.
pub const MAX_LIST: usize = 256;
/// Maximum number of chained type-reference hops.
const MAX_REF_HOPS: usize = 32;

/// Error from parsing a module or decoding BER against a module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asn1Error(pub String);

impl Asn1Error {
    fn new(msg: impl Into<String>) -> Self {
        Asn1Error(msg.into())
    }
}

impl std::fmt::Display for Asn1Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ASN.1 error: {}", self.0)
    }
}

impl std::error::Error for Asn1Error {}

/// Tagging mode from the module header (`DEFINITIONS IMPLICIT TAGS` etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagMode {
    Explicit,
    Implicit,
}

/// A parsed ASN.1 type.
#[derive(Debug, Clone, PartialEq)]
pub enum Type {
    Integer,
    Boolean,
    OctetString,
    ObjectIdentifier,
    Enumerated,
    Null,
    BitString,
    Sequence(Vec<Field>),
    Set(Vec<Field>),
    Choice(Vec<Field>),
    SequenceOf(Box<Type>),
    SetOf(Box<Type>),
    Ref(String),
    Tagged {
        class: Class,
        number: u32,
        mode: TagMode,
        inner: Box<Type>,
    },
}

/// A named component of a SEQUENCE / SET / CHOICE.
#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub name: String,
    pub ty: Type,
    pub optional: bool,
    pub default: bool,
}

/// A decoded value from a leaf field or CHOICE selector.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int(i64),
    Bool(bool),
    Octets(Vec<u8>),
    Oid(String),
    Null,
    /// The selected CHOICE alternative name.
    Choice(String),
}

/// One decoded named field (`path` is `TypeName.fieldName...`).
#[derive(Debug, Clone, PartialEq)]
pub struct Decoded {
    pub path: String,
    pub value: Value,
}

/// A parsed module: a set of named type assignments plus its tagging mode.
#[derive(Debug, Clone)]
pub struct Module {
    tagging: TagMode,
    types: Vec<(String, Type)>,
}

impl Module {
    /// Parse an ASN.1 module (or a bare list of `Name ::= Type` assignments).
    pub fn parse(text: &str) -> Result<Module, Asn1Error> {
        let toks = tokenize(text)?;
        let mut p = Parser {
            toks: &toks,
            pos: 0,
            tagging: TagMode::Explicit,
        };

        let mut had_header = false;
        let mut saw_end = false;
        let mut tagging = TagMode::Explicit;
        if p.peek_is_ident() && p.peek_ident_at(1, "DEFINITIONS") {
            had_header = true;
            p.pos += 1; // module name
            p.pos += 1; // DEFINITIONS
            loop {
                if p.at_end() {
                    return Err(Asn1Error::new("missing BEGIN in module header"));
                }
                if p.eat_ident("BEGIN") {
                    break;
                }
                if p.eat_ident("IMPLICIT") {
                    tagging = TagMode::Implicit;
                } else if p.eat_ident("EXPLICIT") {
                    tagging = TagMode::Explicit;
                } else {
                    p.pos += 1;
                }
            }
        }
        p.tagging = tagging;

        let mut types: Vec<(String, Type)> = Vec::new();
        while !p.at_end() {
            if p.eat_ident("END") {
                saw_end = true;
                if !p.at_end() {
                    return Err(Asn1Error::new("trailing tokens after END"));
                }
                break;
            }
            if p.eat(&Tok::Semi) {
                continue;
            }
            if p.peek_ident("EXPORTS") || p.peek_ident("IMPORTS") {
                p.pos += 1;
                while !p.at_end() && !p.eat(&Tok::Semi) {
                    p.pos += 1;
                }
                continue;
            }
            let name = p.expect_ident()?;
            if p.eat(&Tok::Assign) {
                let ty = p.parse_type()?;
                if let Some(slot) = types.iter_mut().find(|(n, _)| *n == name) {
                    slot.1 = ty;
                } else {
                    types.push((name, ty));
                }
            } else {
                // Value assignment (e.g. `maxInt INTEGER ::= 2147483647`): skip.
                let mut found = false;
                while !p.at_end() {
                    if p.eat(&Tok::Assign) {
                        found = true;
                        break;
                    }
                    if p.peek_ident("END") {
                        break;
                    }
                    p.pos += 1;
                }
                if !found {
                    return Err(Asn1Error::new(format!(
                        "expected '::=' after '{}'",
                        name
                    )));
                }
                if p.peek() == Some(&Tok::LBrace) {
                    p.skip_balanced(Tok::LBrace, Tok::RBrace)?;
                } else if !p.at_end() {
                    p.pos += 1;
                }
            }
        }
        if had_header && !saw_end {
            return Err(Asn1Error::new("missing END in module"));
        }
        Ok(Module { tagging, types })
    }

    /// Module tagging mode (`IMPLICIT` / `EXPLICIT`, default EXPLICIT).
    pub fn tagging(&self) -> TagMode {
        self.tagging
    }

    /// Look up a top-level type assignment by name.
    pub fn lookup(&self, name: &str) -> Option<&Type> {
        self.types.iter().find(|(n, _)| n == name).map(|(_, t)| t)
    }

    /// Decode a single BER element at the start of `bytes` as `type_name`.
    /// Returns the named fields and the number of bytes consumed.
    pub fn decode_bytes(
        &self,
        type_name: &str,
        bytes: &[u8],
    ) -> Result<(Vec<Decoded>, usize), Asn1Error> {
        let tlv = ber::parse_tlv(bytes)
            .ok_or_else(|| Asn1Error::new("truncated or malformed BER element"))?;
        let decoded = self.decode_tlv(type_name, &tlv)?;
        Ok((decoded, tlv.encoded_len))
    }

    /// Decode an already-parsed TLV as `type_name`.
    pub fn decode_tlv(&self, type_name: &str, tlv: &Tlv<'_>) -> Result<Vec<Decoded>, Asn1Error> {
        let ty = self
            .lookup(type_name)
            .ok_or_else(|| Asn1Error::new(format!("unknown type '{}'", type_name)))?;
        let mut dec = Decoder {
            module: self,
            out: Vec::new(),
        };
        dec.decode_tlv(tlv, ty, type_name, 0)?;
        Ok(dec.out)
    }
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Number(i64),
    Str(String),
    Assign,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    LParen,
    RParen,
    Comma,
    Semi,
    DotDot,
    Dot,
}

fn tokenize(text: &str) -> Result<Vec<Tok>, Asn1Error> {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '-' && chars.get(i + 1) == Some(&'-') {
            // Line comment.
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        match c {
            '{' => {
                out.push(Tok::LBrace);
                i += 1;
            }
            '}' => {
                out.push(Tok::RBrace);
                i += 1;
            }
            '[' => {
                out.push(Tok::LBracket);
                i += 1;
            }
            ']' => {
                out.push(Tok::RBracket);
                i += 1;
            }
            '(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            ',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            ';' => {
                out.push(Tok::Semi);
                i += 1;
            }
            ':' => {
                if chars.get(i + 1) == Some(&':') && chars.get(i + 2) == Some(&'=') {
                    out.push(Tok::Assign);
                    i += 3;
                } else {
                    return Err(Asn1Error::new(format!(
                        "unexpected ':' at character {}",
                        i
                    )));
                }
            }
            '"' => {
                i += 1;
                let mut s = String::new();
                while i < chars.len() && chars[i] != '"' {
                    s.push(chars[i]);
                    i += 1;
                }
                if i >= chars.len() {
                    return Err(Asn1Error::new("unterminated string literal"));
                }
                i += 1;
                out.push(Tok::Str(s));
            }
            '\'' => {
                // Bit/hex string literal: '0101'B / 'ff'H.
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    i += 1;
                }
                if i >= chars.len() {
                    return Err(Asn1Error::new("unterminated string literal"));
                }
                i += 1;
                if i < chars.len() && (chars[i] == 'B' || chars[i] == 'H') {
                    i += 1;
                }
                out.push(Tok::Str(String::new()));
            }
            '.' => {
                if chars.get(i + 1) == Some(&'.') {
                    out.push(Tok::DotDot);
                    i += 2;
                } else {
                    out.push(Tok::Dot);
                    i += 1;
                }
            }
            _ if c.is_ascii_digit()
                || (c == '-'
                    && matches!(chars.get(i + 1), Some(d) if d.is_ascii_digit())) =>
            {
                let start = i;
                if c == '-' {
                    i += 1;
                }
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                let s: String = chars[start..i].iter().collect();
                let n = s
                    .parse::<i64>()
                    .map_err(|_| Asn1Error::new(format!("invalid number '{}'", s)))?;
                out.push(Tok::Number(n));
            }
            _ if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                i += 1;
                while i < chars.len() {
                    let ch = chars[i];
                    if ch.is_ascii_alphanumeric() || ch == '_' {
                        i += 1;
                    } else if ch == '-' {
                        // Hyphen allowed inside identifiers, but not `--` (comment).
                        match chars.get(i + 1) {
                            Some(n) if n.is_ascii_alphanumeric() || *n == '_' => i += 1,
                            _ => break,
                        }
                    } else {
                        break;
                    }
                }
                let s: String = chars[start..i].iter().collect();
                out.push(Tok::Ident(s));
            }
            _ => {
                return Err(Asn1Error::new(format!(
                    "unexpected character '{}'",
                    c
                )))
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Parser<'t> {
    toks: &'t [Tok],
    pos: usize,
    tagging: TagMode,
}

impl<'t> Parser<'t> {
    fn at_end(&self) -> bool {
        self.pos >= self.toks.len()
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn eat(&mut self, t: &Tok) -> bool {
        if self.peek() == Some(t) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn eat_ident(&mut self, name: &str) -> bool {
        if self.peek_ident(name) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn peek_ident(&self, name: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(s)) if s == name)
    }

    fn peek_ident_at(&self, off: usize, name: &str) -> bool {
        matches!(self.toks.get(self.pos + off), Some(Tok::Ident(s)) if s == name)
    }

    fn peek_is_ident(&self) -> bool {
        matches!(self.peek(), Some(Tok::Ident(_)))
    }

    fn expect_ident(&mut self) -> Result<String, Asn1Error> {
        match self.peek() {
            Some(Tok::Ident(s)) => {
                let s = s.clone();
                self.pos += 1;
                Ok(s)
            }
            other => Err(Asn1Error::new(format!(
                "expected identifier, got {:?}",
                other
            ))),
        }
    }

    fn expect_number(&mut self) -> Result<i64, Asn1Error> {
        match self.peek() {
            Some(Tok::Number(n)) => {
                let n = *n;
                self.pos += 1;
                Ok(n)
            }
            other => Err(Asn1Error::new(format!("expected number, got {:?}", other))),
        }
    }

    fn expect(&mut self, t: &Tok) -> Result<(), Asn1Error> {
        if self.eat(t) {
            Ok(())
        } else {
            Err(Asn1Error::new(format!(
                "expected {:?}, got {:?}",
                t,
                self.peek()
            )))
        }
    }

    fn skip_balanced(&mut self, open: Tok, close: Tok) -> Result<(), Asn1Error> {
        self.expect(&open)?;
        let mut depth = 1usize;
        while depth > 0 {
            if self.at_end() {
                return Err(Asn1Error::new("unbalanced brackets/braces"));
            }
            let t = self.toks[self.pos].clone();
            self.pos += 1;
            if t == open {
                depth += 1;
            } else if t == close {
                depth -= 1;
            }
        }
        Ok(())
    }

    fn skip_constraints(&mut self) -> Result<(), Asn1Error> {
        while let Some(Tok::LParen) = self.peek() {
            self.skip_balanced(Tok::LParen, Tok::RParen)?;
        }
        Ok(())
    }

    fn parse_fields(&mut self) -> Result<Vec<Field>, Asn1Error> {
        self.expect(&Tok::LBrace)?;
        let mut fields = Vec::new();
        loop {
            if self.eat(&Tok::RBrace) {
                break;
            }
            if self.at_end() {
                return Err(Asn1Error::new("unterminated field list"));
            }
            if self.eat(&Tok::Comma) {
                continue;
            }
            let name = self.expect_ident()?;
            let ty = self.parse_type()?;
            let mut optional = false;
            let mut default = false;
            if self.eat_ident("OPTIONAL") {
                optional = true;
            } else if self.eat_ident("DEFAULT") {
                default = true;
                if self.peek() == Some(&Tok::LBrace) {
                    self.skip_balanced(Tok::LBrace, Tok::RBrace)?;
                } else if !self.at_end() {
                    self.pos += 1;
                } else {
                    return Err(Asn1Error::new("missing DEFAULT value"));
                }
            }
            fields.push(Field {
                name,
                ty,
                optional,
                default,
            });
            if self.peek() == Some(&Tok::RBrace) || self.peek() == Some(&Tok::Comma) {
                continue;
            }
            return Err(Asn1Error::new("expected ',' or '}' in field list"));
        }
        Ok(fields)
    }

    fn parse_type(&mut self) -> Result<Type, Asn1Error> {
        let ty = if self.peek() == Some(&Tok::LBracket) {
            self.pos += 1;
            let mut class = Class::ContextSpecific;
            if self.peek_ident("APPLICATION") {
                class = Class::Application;
                self.pos += 1;
            } else if self.peek_ident("UNIVERSAL") {
                class = Class::Universal;
                self.pos += 1;
            } else if self.peek_ident("PRIVATE") {
                class = Class::Private;
                self.pos += 1;
            } else if self.peek_ident("CONTEXT") || self.peek_ident("CONTEXT-SPECIFIC") {
                class = Class::ContextSpecific;
                self.pos += 1;
            }
            let num = self.expect_number()?;
            let number = u32::try_from(num)
                .map_err(|_| Asn1Error::new(format!("invalid tag number {}", num)))?;
            self.expect(&Tok::RBracket)?;
            let mut mode = self.tagging;
            if self.eat_ident("EXPLICIT") {
                mode = TagMode::Explicit;
            } else if self.eat_ident("IMPLICIT") {
                mode = TagMode::Implicit;
            }
            let inner = self.parse_type()?;
            Type::Tagged {
                class,
                number,
                mode,
                inner: Box::new(inner),
            }
        } else {
            let ident = self.expect_ident()?;
            match ident.as_str() {
                "INTEGER" => Type::Integer,
                "BOOLEAN" => Type::Boolean,
                "OCTET" => {
                    if !self.eat_ident("STRING") {
                        return Err(Asn1Error::new("expected STRING after OCTET"));
                    }
                    Type::OctetString
                }
                "OBJECT" => {
                    if !self.eat_ident("IDENTIFIER") {
                        return Err(Asn1Error::new("expected IDENTIFIER after OBJECT"));
                    }
                    Type::ObjectIdentifier
                }
                "ENUMERATED" => {
                    if self.peek() == Some(&Tok::LBrace) {
                        self.skip_balanced(Tok::LBrace, Tok::RBrace)?;
                    }
                    Type::Enumerated
                }
                "NULL" => Type::Null,
                "BIT" => {
                    if !self.eat_ident("STRING") {
                        return Err(Asn1Error::new("expected STRING after BIT"));
                    }
                    Type::BitString
                }
                "SEQUENCE" | "SET" => {
                    let is_set = ident == "SET";
                    if self.eat_ident("SIZE") {
                        self.skip_balanced(Tok::LParen, Tok::RParen)?;
                    }
                    if self.peek() == Some(&Tok::LBrace) {
                        let fields = self.parse_fields()?;
                        if is_set {
                            Type::Set(fields)
                        } else {
                            Type::Sequence(fields)
                        }
                    } else {
                        if !self.eat_ident("OF") {
                            return Err(Asn1Error::new(format!(
                                "expected '{{' or OF after {}",
                                ident
                            )));
                        }
                        let inner = self.parse_type()?;
                        if is_set {
                            Type::SetOf(Box::new(inner))
                        } else {
                            Type::SequenceOf(Box::new(inner))
                        }
                    }
                }
                "CHOICE" => {
                    let fields = self.parse_fields()?;
                    Type::Choice(fields)
                }
                other => {
                    if other
                        .chars()
                        .next()
                        .map(|c| c.is_ascii_uppercase())
                        .unwrap_or(false)
                    {
                        Type::Ref(other.to_string())
                    } else {
                        return Err(Asn1Error::new(format!(
                            "unexpected type identifier '{}'",
                            other
                        )));
                    }
                }
            }
        };
        self.skip_constraints()?;
        Ok(ty)
    }
}

// ---------------------------------------------------------------------------
// BER named decoder
// ---------------------------------------------------------------------------

struct Decoder<'a> {
    module: &'a Module,
    out: Vec<Decoded>,
}

fn parse_children_strict(value: &[u8]) -> Result<Vec<Tlv<'_>>, Asn1Error> {
    let mut out = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        let t = ber::parse_tlv(rest)
            .ok_or_else(|| Asn1Error::new("malformed BER in constructed value"))?;
        if t.encoded_len == 0 {
            return Err(Asn1Error::new("malformed BER in constructed value"));
        }
        let n = t.encoded_len;
        out.push(t);
        rest = &rest[n..];
    }
    Ok(out)
}

fn synthetic_tlv<'b>(value: &'b [u8], tag_number: u32) -> Tlv<'b> {
    Tlv {
        tag: Tag {
            class: Class::Universal,
            constructed: false,
            number: tag_number,
        },
        value,
        raw: value,
        encoded_len: value.len(),
        indefinite: false,
    }
}

impl<'a> Decoder<'a> {
    fn resolve(&self, ty: &'a Type) -> Result<&'a Type, Asn1Error> {
        let module: &'a Module = self.module;
        let mut cur = ty;
        for _ in 0..MAX_REF_HOPS {
            match cur {
                Type::Ref(name) => {
                    cur = module
                        .lookup(name)
                        .ok_or_else(|| Asn1Error::new(format!("unknown type reference '{}'", name)))?;
                }
                other => return Ok(other),
            }
        }
        Err(Asn1Error::new("type reference cycle"))
    }

    fn tag_matches(&self, tlv: &Tlv<'_>, ty: &'a Type, depth: usize) -> Result<bool, Asn1Error> {
        if depth > MAX_DEPTH {
            return Err(Asn1Error::new("type nesting too deep"));
        }
        Ok(match self.resolve(ty)? {
            Type::Ref(_) => unreachable!(),
            Type::Tagged { class, number, .. } => {
                tlv.tag.class == *class && tlv.tag.number == *number
            }
            Type::Sequence(_) | Type::SequenceOf(_) => {
                tlv.is_universal(ber::TAG_SEQUENCE) && tlv.tag.constructed
            }
            Type::Set(_) | Type::SetOf(_) => {
                tlv.is_universal(ber::TAG_SET) && tlv.tag.constructed
            }
            Type::Choice(alts) => {
                let mut any = false;
                for alt in alts {
                    if self.tag_matches(tlv, &alt.ty, depth + 1)? {
                        any = true;
                        break;
                    }
                }
                any
            }
            Type::Integer => tlv.is_universal(ber::TAG_INTEGER) && !tlv.tag.constructed,
            Type::Enumerated => tlv.is_universal(ber::TAG_ENUMERATED) && !tlv.tag.constructed,
            Type::Boolean => tlv.is_universal(ber::TAG_BOOLEAN) && !tlv.tag.constructed,
            Type::OctetString => tlv.is_universal(ber::TAG_OCTET_STRING),
            Type::BitString => tlv.is_universal(ber::TAG_BIT_STRING),
            Type::ObjectIdentifier => {
                tlv.is_universal(ber::TAG_OBJECT_IDENTIFIER) && !tlv.tag.constructed
            }
            Type::Null => tlv.is_universal(ber::TAG_NULL) && !tlv.tag.constructed,
        })
    }

    fn decode_tlv(
        &mut self,
        tlv: &Tlv<'_>,
        ty: &'a Type,
        path: &str,
        depth: usize,
    ) -> Result<(), Asn1Error> {
        if depth > MAX_DEPTH {
            return Err(Asn1Error::new(format!(
                "nesting depth limit exceeded at {}",
                path
            )));
        }
        match self.resolve(ty)? {
            Type::Ref(_) => unreachable!(),
            Type::Tagged {
                class,
                number,
                mode,
                inner,
            } => {
                if tlv.tag.class != *class || tlv.tag.number != *number {
                    return Err(Asn1Error::new(format!("tag mismatch at {}", path)));
                }
                match mode {
                    TagMode::Explicit => {
                        let kids = parse_children_strict(tlv.value)?;
                        if kids.len() != 1 {
                            return Err(Asn1Error::new(format!(
                                "explicit tag at {} must wrap exactly one element",
                                path
                            )));
                        }
                        self.decode_tlv(&kids[0], inner, path, depth + 1)
                    }
                    TagMode::Implicit => {
                        let resolved = self.resolve(inner)?;
                        match resolved {
                            // X.690: CHOICE / nested tags cannot be implicitly replaced;
                            // encoded as a single wrapped element.
                            Type::Choice(_) | Type::Tagged { .. } => {
                                let kids = parse_children_strict(tlv.value)?;
                                if kids.len() != 1 {
                                    return Err(Asn1Error::new(format!(
                                        "implicit tag at {} wraps unsupported content",
                                        path
                                    )));
                                }
                                self.decode_tlv(&kids[0], inner, path, depth + 1)
                            }
                            Type::Sequence(fields) => {
                                let kids = parse_children_strict(tlv.value)?;
                                self.decode_fields(&kids, fields, path, depth + 1, false)
                            }
                            Type::Set(fields) => {
                                let kids = parse_children_strict(tlv.value)?;
                                self.decode_fields(&kids, fields, path, depth + 1, true)
                            }
                            Type::SequenceOf(elem) | Type::SetOf(elem) => {
                                let kids = parse_children_strict(tlv.value)?;
                                self.decode_list(&kids, elem, path, depth + 1)
                            }
                            other => {
                                let tag_num = primitive_universal_tag(other).ok_or_else(|| {
                                    Asn1Error::new(format!(
                                        "unsupported implicit tagging at {}",
                                        path
                                    ))
                                })?;
                                let syn = synthetic_tlv(tlv.value, tag_num);
                                self.decode_primitive_into(&syn, other, path)
                            }
                        }
                    }
                }
            }
            Type::Sequence(fields) => {
                if !tlv.is_universal(ber::TAG_SEQUENCE) || !tlv.tag.constructed {
                    return Err(Asn1Error::new(format!("expected SEQUENCE at {}", path)));
                }
                let kids = parse_children_strict(tlv.value)?;
                self.decode_fields(&kids, fields, path, depth + 1, false)
            }
            Type::Set(fields) => {
                if !tlv.is_universal(ber::TAG_SET) || !tlv.tag.constructed {
                    return Err(Asn1Error::new(format!("expected SET at {}", path)));
                }
                let kids = parse_children_strict(tlv.value)?;
                self.decode_fields(&kids, fields, path, depth + 1, true)
            }
            Type::SequenceOf(elem) => {
                if !tlv.is_universal(ber::TAG_SEQUENCE) || !tlv.tag.constructed {
                    return Err(Asn1Error::new(format!("expected SEQUENCE OF at {}", path)));
                }
                let kids = parse_children_strict(tlv.value)?;
                self.decode_list(&kids, elem, path, depth + 1)
            }
            Type::SetOf(elem) => {
                if !tlv.is_universal(ber::TAG_SET) || !tlv.tag.constructed {
                    return Err(Asn1Error::new(format!("expected SET OF at {}", path)));
                }
                let kids = parse_children_strict(tlv.value)?;
                self.decode_list(&kids, elem, path, depth + 1)
            }
            Type::Choice(alts) => self.decode_choice(tlv, alts, path, depth + 1),
            prim => self.decode_primitive_into(tlv, prim, path),
        }
    }

    fn decode_list(
        &mut self,
        kids: &[Tlv<'_>],
        elem: &'a Type,
        path: &str,
        depth: usize,
    ) -> Result<(), Asn1Error> {
        for k in kids.iter().take(MAX_LIST) {
            self.decode_tlv(k, elem, path, depth + 1)?;
        }
        Ok(())
    }

    fn decode_choice(
        &mut self,
        tlv: &Tlv<'_>,
        alts: &'a [Field],
        path: &str,
        depth: usize,
    ) -> Result<(), Asn1Error> {
        for alt in alts {
            if self.tag_matches(tlv, &alt.ty, 0)? {
                self.out.push(Decoded {
                    path: path.to_string(),
                    value: Value::Choice(alt.name.clone()),
                });
                let child_path = format!("{}.{}", path, alt.name);
                self.decode_tlv(tlv, &alt.ty, &child_path, depth + 1)?;
                return Ok(());
            }
        }
        Err(Asn1Error::new(format!(
            "no CHOICE alternative matched at {}",
            path
        )))
    }

    fn decode_fields(
        &mut self,
        kids: &[Tlv<'_>],
        fields: &'a [Field],
        path: &str,
        depth: usize,
        unordered: bool,
    ) -> Result<(), Asn1Error> {
        if depth > MAX_DEPTH {
            return Err(Asn1Error::new(format!(
                "nesting depth limit exceeded at {}",
                path
            )));
        }
        if unordered {
            let mut used = vec![false; kids.len()];
            for f in fields {
                let mut found = None;
                for (i, k) in kids.iter().enumerate() {
                    if !used[i] && self.tag_matches(k, &f.ty, 0)? {
                        found = Some(i);
                        break;
                    }
                }
                match found {
                    Some(i) => {
                        used[i] = true;
                        let cp = format!("{}.{}", path, f.name);
                        self.decode_tlv(&kids[i], &f.ty, &cp, depth + 1)?;
                    }
                    None => {
                        if !f.optional && !f.default {
                            return Err(Asn1Error::new(format!(
                                "missing required field '{}.{}'",
                                path, f.name
                            )));
                        }
                    }
                }
            }
            return Ok(());
        }
        let mut idx = 0usize;
        for f in fields {
            if idx >= kids.len() {
                if f.optional || f.default {
                    continue;
                }
                return Err(Asn1Error::new(format!(
                    "missing required field '{}.{}'",
                    path, f.name
                )));
            }
            let k = &kids[idx];
            if self.tag_matches(k, &f.ty, 0)? {
                let cp = format!("{}.{}", path, f.name);
                self.decode_tlv(k, &f.ty, &cp, depth + 1)?;
                idx += 1;
            } else if f.optional || f.default {
                continue;
            } else {
                return Err(Asn1Error::new(format!(
                    "unexpected tag for field '{}.{}'",
                    path, f.name
                )));
            }
        }
        Ok(())
    }

    fn decode_primitive_into(
        &mut self,
        tlv: &Tlv<'_>,
        prim: &'a Type,
        path: &str,
    ) -> Result<(), Asn1Error> {
        let value = match prim {
            Type::Integer => {
                if !tlv.is_universal(ber::TAG_INTEGER) || tlv.tag.constructed {
                    return Err(Asn1Error::new(format!("expected INTEGER at {}", path)));
                }
                Value::Int(ber::decode_signed_bytes(tlv.value).ok_or_else(|| {
                    Asn1Error::new(format!("invalid INTEGER at {}", path))
                })?)
            }
            Type::Enumerated => {
                if !tlv.is_universal(ber::TAG_ENUMERATED) || tlv.tag.constructed {
                    return Err(Asn1Error::new(format!("expected ENUMERATED at {}", path)));
                }
                Value::Int(ber::decode_signed_bytes(tlv.value).ok_or_else(|| {
                    Asn1Error::new(format!("invalid ENUMERATED at {}", path))
                })?)
            }
            Type::Boolean => {
                if !tlv.is_universal(ber::TAG_BOOLEAN) {
                    return Err(Asn1Error::new(format!("expected BOOLEAN at {}", path)));
                }
                Value::Bool(ber::decode_boolean(tlv).ok_or_else(|| {
                    Asn1Error::new(format!("invalid BOOLEAN at {}", path))
                })?)
            }
            Type::OctetString => {
                if !tlv.is_universal(ber::TAG_OCTET_STRING) {
                    return Err(Asn1Error::new(format!("expected OCTET STRING at {}", path)));
                }
                Value::Octets(ber::decode_octet_string(tlv).ok_or_else(|| {
                    Asn1Error::new(format!("invalid OCTET STRING at {}", path))
                })?)
            }
            Type::ObjectIdentifier => {
                if !tlv.is_universal(ber::TAG_OBJECT_IDENTIFIER) || tlv.tag.constructed {
                    return Err(Asn1Error::new(format!(
                        "expected OBJECT IDENTIFIER at {}",
                        path
                    )));
                }
                Value::Oid(ber::decode_oid(tlv).ok_or_else(|| {
                    Asn1Error::new(format!("invalid OBJECT IDENTIFIER at {}", path))
                })?)
            }
            Type::Null => {
                if !tlv.is_universal(ber::TAG_NULL) {
                    return Err(Asn1Error::new(format!("expected NULL at {}", path)));
                }
                ber::decode_null(tlv)
                    .ok_or_else(|| Asn1Error::new(format!("invalid NULL at {}", path)))?;
                Value::Null
            }
            Type::BitString => {
                if !tlv.is_universal(ber::TAG_BIT_STRING) {
                    return Err(Asn1Error::new(format!("expected BIT STRING at {}", path)));
                }
                Value::Octets(tlv.value.to_vec())
            }
            _ => {
                return Err(Asn1Error::new(format!(
                    "type at {} is not a primitive",
                    path
                )))
            }
        };
        self.out.push(Decoded {
            path: path.to_string(),
            value,
        });
        Ok(())
    }
}

fn primitive_universal_tag(ty: &Type) -> Option<u32> {
    match ty {
        Type::Integer => Some(ber::TAG_INTEGER),
        Type::Enumerated => Some(ber::TAG_ENUMERATED),
        Type::Boolean => Some(ber::TAG_BOOLEAN),
        Type::OctetString => Some(ber::TAG_OCTET_STRING),
        Type::ObjectIdentifier => Some(ber::TAG_OBJECT_IDENTIFIER),
        Type::Null => Some(ber::TAG_NULL),
        Type::BitString => Some(ber::TAG_BIT_STRING),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_module_header_tags_and_comments() {
        let text = r#"
            -- LDAP-ish test module
            Demo DEFINITIONS IMPLICIT TAGS ::= BEGIN
            -- type assignment with comment
            Msg ::= SEQUENCE {
                id INTEGER,          -- trailing comment
                opts [0] OPTIONS OPTIONAL,
                tag [APPLICATION 3] EXPLICIT Payload
            }
            OPTIONS ::= SET { a BOOLEAN, b NULL }
            Payload ::= [APPLICATION 3] SEQUENCE { data OCTET STRING }
            END
        "#;
        let m = Module::parse(text).unwrap();
        assert_eq!(m.tagging(), TagMode::Implicit);
        let Type::Sequence(fields) = m.lookup("Msg").unwrap() else {
            panic!("Msg should be SEQUENCE");
        };
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0].name, "id");
        assert!(!fields[0].optional);
        assert!(fields[1].optional);
        assert!(matches!(
            fields[1].ty,
            Type::Tagged {
                class: Class::ContextSpecific,
                number: 0,
                mode: TagMode::Implicit,
                ..
            }
        ));
        assert!(matches!(
            fields[2].ty,
            Type::Tagged {
                class: Class::Application,
                number: 3,
                mode: TagMode::Explicit,
                ..
            }
        ));
    }

    #[test]
    fn module_without_header_parses() {
        let m = Module::parse("A ::= INTEGER\nB ::= OCTET STRING").unwrap();
        assert_eq!(m.tagging(), TagMode::Explicit);
        assert_eq!(m.lookup("A"), Some(&Type::Integer));
        assert_eq!(m.lookup("B"), Some(&Type::OctetString));
    }
}
