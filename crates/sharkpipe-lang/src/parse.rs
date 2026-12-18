//! Hand-written lexer + parser for the sharkpipe Pipe DSL.
//!
//! Grammar:
//! ```text
//! script   := stmt (("|" | NEWLINE | ";") stmt)* ["|"]
//! stmt     := IDENT "(" args? ")"
//! args     := arg ("," arg)* ","?
//! arg      := IDENT "=" value | value
//! value    := STRING | NUMBER | BOOL | IDENT (dotted allowed) | list | "-" NUMBER
//! list     := "[" (value ("," value)*)? "]"
//! STRING   := "..." or '...' with escapes \\ \" \' \n \t \r \xNN
//! ```
//! All error positions are byte offsets into the script.

use crate::LangError;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    /// Bare (possibly dotted) identifier, e.g. `ip.src` or `frame`.
    Ident(String),
    List(Vec<Value>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Arg {
    Positional(Value),
    Named(String, Value),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stmt {
    pub command: String,
    pub args: Vec<Arg>,
    pub pos: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Script {
    pub stmts: Vec<Stmt>,
}

#[derive(Debug, Clone, PartialEq)]
enum TokKind {
    Ident(String),
    Str(String),
    Int(i64),
    Float(f64),
    LParen,
    RParen,
    Comma,
    Eq,
    LBracket,
    RBracket,
    Pipe,
    Semi,
    Newline,
    Eof,
}

impl TokKind {
    fn describe(&self) -> String {
        match self {
            TokKind::Ident(s) => format!("identifier '{}'", s),
            TokKind::Str(_) => "string".to_string(),
            TokKind::Int(_) | TokKind::Float(_) => "number".to_string(),
            TokKind::LParen => "'('".to_string(),
            TokKind::RParen => "')'".to_string(),
            TokKind::Comma => "','".to_string(),
            TokKind::Eq => "'='".to_string(),
            TokKind::LBracket => "'['".to_string(),
            TokKind::RBracket => "']'".to_string(),
            TokKind::Pipe => "'|'".to_string(),
            TokKind::Semi => "';'".to_string(),
            TokKind::Newline => "newline".to_string(),
            TokKind::Eof => "end of input".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    pos: usize,
}

fn perr(message: impl Into<String>, position: usize) -> LangError {
    LangError::Parse {
        message: message.into(),
        position,
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn lex_string(src: &str, start: usize) -> Result<(String, usize), LangError> {
    let b = src.as_bytes();
    let q = b[start];
    let mut i = start + 1;
    let mut out = String::new();
    while i < b.len() {
        let c = b[i];
        if c == q {
            return Ok((out, i + 1));
        }
        if c == b'\n' || c == b'\r' {
            return Err(perr("unterminated string", start));
        }
        if c == b'\\' {
            if i + 1 >= b.len() {
                return Err(perr("unterminated string", start));
            }
            let e = b[i + 1];
            match e {
                b'\\' => {
                    out.push('\\');
                    i += 2;
                }
                b'"' => {
                    out.push('"');
                    i += 2;
                }
                b'\'' => {
                    out.push('\'');
                    i += 2;
                }
                b'n' => {
                    out.push('\n');
                    i += 2;
                }
                b't' => {
                    out.push('\t');
                    i += 2;
                }
                b'r' => {
                    out.push('\r');
                    i += 2;
                }
                b'x' => {
                    if i + 3 >= b.len() {
                        return Err(perr("invalid \\x escape (expected two hex digits)", i));
                    }
                    match (hex_val(b[i + 2]), hex_val(b[i + 3])) {
                        (Some(h1), Some(h2)) => {
                            out.push(((h1 << 4) | h2) as char);
                            i += 4;
                        }
                        _ => {
                            return Err(perr("invalid \\x escape (expected two hex digits)", i));
                        }
                    }
                }
                other => {
                    return Err(perr(format!("invalid escape \\{}", other as char), i));
                }
            }
        } else {
            let ch = src[i..]
                .chars()
                .next()
                .ok_or_else(|| perr("unterminated string", start))?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Err(perr("unterminated string", start))
}

fn lex_number(
    src: &str,
    start: usize,
    neg: bool,
    tok_pos: usize,
) -> Result<(TokKind, usize), LangError> {
    let b = src.as_bytes();
    let mut i = start;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut is_float = false;
    if i + 1 < b.len() && b[i] == b'.' && b[i + 1].is_ascii_digit() {
        is_float = true;
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    let text = &src[start..i];
    if is_float {
        let v: f64 = text
            .parse()
            .map_err(|_| perr(format!("invalid number '{}'", text), tok_pos))?;
        Ok((TokKind::Float(if neg { -v } else { v }), i))
    } else {
        match text.parse::<i64>() {
            Ok(v) => Ok((TokKind::Int(if neg { -v } else { v }), i)),
            Err(_) => {
                let v: f64 = text
                    .parse()
                    .map_err(|_| perr(format!("invalid number '{}'", text), tok_pos))?;
                Ok((TokKind::Float(if neg { -v } else { v }), i))
            }
        }
    }
}

fn lex(src: &str) -> Result<Vec<Tok>, LangError> {
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    let mut out: Vec<Tok> = Vec::new();
    while i < n {
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\r' => i += 1,
            b'\n' => {
                out.push(Tok {
                    kind: TokKind::Newline,
                    pos: i,
                });
                i += 1;
            }
            b'#' => {
                while i < n && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'(' => {
                out.push(Tok {
                    kind: TokKind::LParen,
                    pos: i,
                });
                i += 1;
            }
            b')' => {
                out.push(Tok {
                    kind: TokKind::RParen,
                    pos: i,
                });
                i += 1;
            }
            b',' => {
                out.push(Tok {
                    kind: TokKind::Comma,
                    pos: i,
                });
                i += 1;
            }
            b'=' => {
                out.push(Tok {
                    kind: TokKind::Eq,
                    pos: i,
                });
                i += 1;
            }
            b'[' => {
                out.push(Tok {
                    kind: TokKind::LBracket,
                    pos: i,
                });
                i += 1;
            }
            b']' => {
                out.push(Tok {
                    kind: TokKind::RBracket,
                    pos: i,
                });
                i += 1;
            }
            b'|' => {
                out.push(Tok {
                    kind: TokKind::Pipe,
                    pos: i,
                });
                i += 1;
            }
            b';' => {
                out.push(Tok {
                    kind: TokKind::Semi,
                    pos: i,
                });
                i += 1;
            }
            b'"' | b'\'' => {
                let (s, next) = lex_string(src, i)?;
                out.push(Tok {
                    kind: TokKind::Str(s),
                    pos: i,
                });
                i = next;
            }
            b'-' => {
                if i + 1 < n && b[i + 1].is_ascii_digit() {
                    let (kind, next) = lex_number(src, i + 1, true, i)?;
                    out.push(Tok { kind, pos: i });
                    i = next;
                } else {
                    return Err(perr("unexpected '-': expected a number", i));
                }
            }
            b'0'..=b'9' => {
                let (kind, next) = lex_number(src, i, false, i)?;
                out.push(Tok { kind, pos: i });
                i = next;
            }
            _ if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                i += 1;
                while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
                    i += 1;
                }
                out.push(Tok {
                    kind: TokKind::Ident(src[start..i].to_string()),
                    pos: start,
                });
            }
            _ => {
                let ch = src[i..].chars().next().unwrap_or('?');
                return Err(perr(format!("unexpected character {:?}", ch), i));
            }
        }
    }
    out.push(Tok {
        kind: TokKind::Eof,
        pos: n,
    });
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    idx: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.idx]
    }

    fn bump(&mut self) -> Tok {
        let t = self.toks[self.idx].clone();
        if self.idx + 1 < self.toks.len() {
            self.idx += 1;
        }
        t
    }

    fn peek_kind_at(&self, offset: usize) -> Option<&TokKind> {
        self.toks.get(self.idx + offset).map(|t| &t.kind)
    }

    fn is_sep(kind: &TokKind) -> bool {
        matches!(kind, TokKind::Pipe | TokKind::Semi | TokKind::Newline)
    }

    fn skip_seps(&mut self) {
        while Self::is_sep(&self.peek().kind) {
            self.bump();
        }
    }

    fn parse_statement(&mut self) -> Result<Stmt, LangError> {
        let tok = self.bump();
        let (command, pos) = match tok.kind {
            TokKind::Ident(s) => (s, tok.pos),
            other => {
                return Err(perr(
                    format!("expected a command name, found {}", other.describe()),
                    tok.pos,
                ));
            }
        };
        if !matches!(self.peek().kind, TokKind::LParen) {
            let t = self.peek();
            return Err(perr(
                format!(
                    "expected '(' after command '{}', found {}",
                    command,
                    t.kind.describe()
                ),
                t.pos,
            ));
        }
        self.bump(); // '('
        let mut args: Vec<Arg> = Vec::new();
        if !matches!(self.peek().kind, TokKind::RParen) {
            loop {
                args.push(self.parse_arg(&command)?);
                match &self.peek().kind {
                    TokKind::Comma => {
                        self.bump();
                        if matches!(self.peek().kind, TokKind::RParen) {
                            break; // trailing comma
                        }
                    }
                    TokKind::RParen => break,
                    other => {
                        let t = self.peek();
                        return Err(perr(
                            format!(
                                "expected ',' or ')' in arguments of '{}', found {}",
                                command,
                                other.describe()
                            ),
                            t.pos,
                        ));
                    }
                }
            }
        }
        if matches!(self.peek().kind, TokKind::RParen) {
            self.bump();
        } else {
            let t = self.peek();
            return Err(perr(
                format!(
                    "missing ')' to close '{}', found {}",
                    command,
                    t.kind.describe()
                ),
                t.pos,
            ));
        }
        Ok(Stmt { command, args, pos })
    }

    fn parse_arg(&mut self, command: &str) -> Result<Arg, LangError> {
        if let TokKind::Ident(name) = &self.peek().kind {
            if matches!(self.peek_kind_at(1), Some(TokKind::Eq)) {
                let name = name.clone();
                self.bump(); // ident
                self.bump(); // '='
                let v = self.parse_value(command)?;
                return Ok(Arg::Named(name, v));
            }
        }
        Ok(Arg::Positional(self.parse_value(command)?))
    }

    fn parse_value(&mut self, command: &str) -> Result<Value, LangError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokKind::Str(s) => {
                self.bump();
                Ok(Value::Str(s))
            }
            TokKind::Int(v) => {
                self.bump();
                Ok(Value::Int(v))
            }
            TokKind::Float(v) => {
                self.bump();
                Ok(Value::Float(v))
            }
            TokKind::Ident(s) => {
                self.bump();
                match s.as_str() {
                    "true" => Ok(Value::Bool(true)),
                    "false" => Ok(Value::Bool(false)),
                    _ => Ok(Value::Ident(s)),
                }
            }
            TokKind::LBracket => {
                self.bump();
                let mut items: Vec<Value> = Vec::new();
                if !matches!(self.peek().kind, TokKind::RBracket) {
                    loop {
                        items.push(self.parse_value(command)?);
                        match &self.peek().kind {
                            TokKind::Comma => {
                                self.bump();
                                if matches!(self.peek().kind, TokKind::RBracket) {
                                    break;
                                }
                            }
                            TokKind::RBracket => break,
                            other => {
                                let t = self.peek();
                                return Err(perr(
                                    format!(
                                        "expected ',' or ']' in list argument of '{}', found {}",
                                        command,
                                        other.describe()
                                    ),
                                    t.pos,
                                ));
                            }
                        }
                    }
                }
                if matches!(self.peek().kind, TokKind::RBracket) {
                    self.bump();
                } else {
                    let t = self.peek();
                    return Err(perr(
                        format!(
                            "missing ']' to close list in '{}', found {}",
                            command,
                            t.kind.describe()
                        ),
                        t.pos,
                    ));
                }
                Ok(Value::List(items))
            }
            other => Err(perr(
                format!(
                    "expected a value in arguments of '{}', found {}",
                    command,
                    other.describe()
                ),
                tok.pos,
            )),
        }
    }
}

pub fn parse_script(src: &str) -> Result<Script, LangError> {
    let toks = lex(src)?;
    let mut p = Parser { toks, idx: 0 };
    p.skip_seps();
    if matches!(p.peek().kind, TokKind::Eof) {
        return Err(perr("empty script", 0));
    }
    let mut stmts: Vec<Stmt> = Vec::new();
    loop {
        p.skip_seps();
        if matches!(p.peek().kind, TokKind::Eof) {
            break;
        }
        let stmt = p.parse_statement()?;
        stmts.push(stmt);
        match &p.peek().kind {
            TokKind::Eof => break,
            k if Parser::is_sep(k) => {
                p.bump();
            }
            other => {
                let t = p.peek();
                return Err(perr(
                    format!(
                        "expected '|', ';' or newline between statements, found {}",
                        other.describe()
                    ),
                    t.pos,
                ));
            }
        }
    }
    if stmts.is_empty() {
        return Err(perr("empty script", 0));
    }
    Ok(Script { stmts })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pipe_and_named_args() {
        let script = parse_script("open(\"a.pcapng\") | summary()").unwrap();
        assert_eq!(script.stmts.len(), 2);
        assert_eq!(script.stmts[0].command, "open");
        assert_eq!(
            script.stmts[0].args,
            vec![Arg::Positional(Value::Str("a.pcapng".into()))]
        );
    }

    #[test]
    fn error_positions() {
        let e = parse_script("open(\"abc\"").unwrap_err();
        match e {
            LangError::Parse { position, .. } => assert_eq!(position, 10),
            other => panic!("unexpected error: {:?}", other),
        }
        let e = parse_script("open(\"abc)").unwrap_err();
        match e {
            LangError::Parse { position, .. } => assert_eq!(position, 5),
            other => panic!("unexpected error: {:?}", other),
        }
        let e = parse_script("  \n # only comment\n").unwrap_err();
        match e {
            LangError::Parse { message, position } => {
                assert_eq!(position, 0);
                assert!(message.contains("empty"));
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn parses_values() {
        let script = parse_script(
            "select(fields=[frame, ip.src], limit=5)\nfilter('frame.len > 10')\nopen(path=\"x\", max_frames=2)",
        )
        .unwrap();
        assert_eq!(script.stmts.len(), 3);
        assert_eq!(script.stmts[0].command, "select");
        assert_eq!(script.stmts[1].command, "filter");
        assert_eq!(script.stmts[2].command, "open");
    }
}
