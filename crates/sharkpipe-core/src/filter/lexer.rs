//! Lexer for the display-filter grammar.

use super::ast::{Token, TokenKind};
use super::FilterError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn tok_err(message: impl Into<String>, position: usize) -> FilterError {
    FilterError::Parse {
        message: message.into(),
        position,
    }
}

fn is_tok_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == ':'
}

/// True for `aa:bb:cc:dd:ee:ff` shaped strings (case-insensitive).
pub(crate) fn is_mac(s: &str) -> bool {
    let mut count = 0usize;
    for part in s.split(':') {
        if part.len() != 2 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
        count += 1;
    }
    count == 6
}

pub fn lex(src: &str) -> Result<Vec<Token>, FilterError> {
    let chars: Vec<(usize, char)> = src.char_indices().collect();
    let n = chars.len();
    let mut tokens: Vec<Token> = Vec::new();
    let mut i = 0usize;
    // Inside `field[...]` subscripts: `:` / `-` / digits lex individually.
    let mut in_subscript = false;

    let at = |k: usize| -> Option<char> {
        if k < n {
            Some(chars[k].1)
        } else {
            None
        }
    };

    while i < n {
        let (pos, c) = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }

        // Subscript-specific tokens.
        if in_subscript {
            match c {
                ']' => {
                    tokens.push(Token { kind: TokenKind::RBracket, pos });
                    in_subscript = false;
                    i += 1;
                    continue;
                }
                ':' => {
                    tokens.push(Token { kind: TokenKind::Colon, pos });
                    i += 1;
                    continue;
                }
                '-' => {
                    tokens.push(Token { kind: TokenKind::Minus, pos });
                    i += 1;
                    continue;
                }
                _ if c.is_ascii_digit() => {
                    let mut j = i + 1;
                    while j < n && chars[j].1.is_ascii_digit() {
                        j += 1;
                    }
                    let end = if j < n { chars[j].0 } else { src.len() };
                    let raw = &src[pos..end];
                    match raw.parse::<u64>() {
                        Ok(v) => tokens.push(Token { kind: TokenKind::Int(v), pos }),
                        Err(_) => {
                            return Err(tok_err(
                                format!("invalid subscript index '{}'", raw),
                                pos,
                            ))
                        }
                    }
                    i = j;
                    continue;
                }
                other => {
                    return Err(tok_err(
                        format!("unexpected character '{}' in subscript", other),
                        pos,
                    ))
                }
            }
        }

        match c {
            '(' => {
                tokens.push(Token { kind: TokenKind::LParen, pos });
                i += 1;
            }
            ')' => {
                tokens.push(Token { kind: TokenKind::RParen, pos });
                i += 1;
            }
            '[' => {
                tokens.push(Token { kind: TokenKind::LBracket, pos });
                in_subscript = true;
                i += 1;
            }
            ']' => {
                return Err(tok_err("unexpected ']'", pos));
            }
            '{' => {
                tokens.push(Token { kind: TokenKind::LBrace, pos });
                i += 1;
            }
            '}' => {
                tokens.push(Token { kind: TokenKind::RBrace, pos });
                i += 1;
            }
            ',' => {
                tokens.push(Token { kind: TokenKind::Comma, pos });
                i += 1;
            }
            '!' => {
                if at(i + 1) == Some('=') {
                    tokens.push(Token { kind: TokenKind::Ne, pos });
                    i += 2;
                } else {
                    tokens.push(Token { kind: TokenKind::Not, pos });
                    i += 1;
                }
            }
            '=' => {
                if at(i + 1) == Some('=') {
                    tokens.push(Token { kind: TokenKind::Eq, pos });
                    i += 2;
                } else {
                    return Err(tok_err("unexpected '=' (did you mean '==')", pos));
                }
            }
            '<' => {
                if at(i + 1) == Some('=') {
                    tokens.push(Token { kind: TokenKind::Le, pos });
                    i += 2;
                } else {
                    tokens.push(Token { kind: TokenKind::Lt, pos });
                    i += 1;
                }
            }
            '>' => {
                if at(i + 1) == Some('=') {
                    tokens.push(Token { kind: TokenKind::Ge, pos });
                    i += 2;
                } else {
                    tokens.push(Token { kind: TokenKind::Gt, pos });
                    i += 1;
                }
            }
            '&' => {
                if at(i + 1) == Some('&') {
                    tokens.push(Token { kind: TokenKind::And, pos });
                    i += 2;
                } else {
                    tokens.push(Token { kind: TokenKind::BitAnd, pos });
                    i += 1;
                }
            }
            '|' => {
                if at(i + 1) == Some('|') {
                    tokens.push(Token { kind: TokenKind::Or, pos });
                    i += 2;
                } else {
                    tokens.push(Token { kind: TokenKind::BitOr, pos });
                    i += 1;
                }
            }
            '^' => {
                tokens.push(Token { kind: TokenKind::BitXor, pos });
                i += 1;
            }
            '~' => {
                tokens.push(Token { kind: TokenKind::Tilde, pos });
                i += 1;
            }
            '.' if at(i + 1) == Some('.') => {
                tokens.push(Token { kind: TokenKind::Range, pos });
                i += 2;
            }
            '"' | '\'' => {
                let ls = lex_string(&chars, i)?;
                let kind = if ls.high_byte {
                    TokenKind::Bytes(ls.bytes)
                } else {
                    TokenKind::Str(ls.text)
                };
                tokens.push(Token { kind, pos });
                i = ls.next_i;
            }
            _ if is_tok_char(c) => {
                let mut j = i + 1;
                while j < n && is_tok_char(chars[j].1) {
                    // Stop before a `..` range separator (`8000..8080`).
                    if chars[j].1 == '.' && j + 1 < n && chars[j + 1].1 == '.' {
                        break;
                    }
                    j += 1;
                }
                let end = if j < n { chars[j].0 } else { src.len() };
                let raw = &src[pos..end];
                let kind = classify_raw(raw, pos)?;
                tokens.push(Token { kind, pos });
                i = j;
            }
            other => return Err(tok_err(format!("unexpected character '{}'", other), pos)),
        }
    }
    tokens.push(Token {
        kind: TokenKind::Eof,
        pos: src.len(),
    });
    Ok(tokens)
}

fn hex_val(c: char) -> Option<u8> {
    c.to_digit(16).map(|d| d as u8)
}

fn lex_string(chars: &[(usize, char)], start: usize) -> Result<LexStrOut, FilterError> {
    let (start_pos, quote) = chars[start];
    let n = chars.len();
    let mut out = String::new();
    let mut bytes: Vec<u8> = Vec::new();
    let mut high_byte = false;
    let mut i = start + 1;
    while i < n {
        let (_, ch) = chars[i];
        if ch == '\\' {
            let Some(&(_, esc)) = chars.get(i + 1) else {
                return Err(tok_err("unterminated string literal", start_pos));
            };
            match esc {
                '\\' => {
                    out.push('\\');
                    bytes.push(b'\\');
                    i += 2;
                }
                '"' => {
                    out.push('"');
                    bytes.push(b'"');
                    i += 2;
                }
                '\'' => {
                    out.push('\'');
                    bytes.push(b'\'');
                    i += 2;
                }
                'n' => {
                    out.push('\n');
                    bytes.push(b'\n');
                    i += 2;
                }
                't' => {
                    out.push('\t');
                    bytes.push(b'\t');
                    i += 2;
                }
                'r' => {
                    out.push('\r');
                    bytes.push(b'\r');
                    i += 2;
                }
                '0' => {
                    out.push('\0');
                    bytes.push(0);
                    i += 2;
                }
                'x' | 'X' => {
                    let h1 = chars.get(i + 2).and_then(|&(_, c)| hex_val(c));
                    let h2 = chars.get(i + 3).and_then(|&(_, c)| hex_val(c));
                    let Some((a, b)) = h1.zip(h2) else {
                        return Err(tok_err(
                            "invalid hex escape (expected \\xNN)",
                            start_pos,
                        ));
                    };
                    let byte = (a << 4) | b;
                    if byte >= 0x80 {
                        high_byte = true;
                    }
                    out.push(byte as char);
                    bytes.push(byte);
                    i += 4;
                }
                // Keep unknown escapes verbatim so regex patterns such as
                // "\.com$" pass through to the regex engine untouched.
                other => {
                    out.push('\\');
                    out.push(other);
                    bytes.push(b'\\');
                    let mut buf = [0u8; 4];
                    bytes.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
                    i += 2;
                }
            }
        } else if ch == quote {
            return Ok(LexStrOut {
                text: out,
                bytes,
                high_byte,
                next_i: i + 1,
            });
        } else {
            out.push(ch);
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            i += 1;
        }
    }
    Err(tok_err("unterminated string literal", start_pos))
}

struct LexStrOut {
    text: String,
    bytes: Vec<u8>,
    high_byte: bool,
    next_i: usize,
}

fn classify_raw(raw: &str, pos: usize) -> Result<TokenKind, FilterError> {
    let first = raw.chars().next().unwrap_or('\0');

    // Anything containing ':' is an address literal (IPv6 / MAC).
    if raw.contains(':') {
        if is_mac(raw) {
            return Ok(TokenKind::Mac(raw.to_ascii_lowercase()));
        }
        if let Ok(v6) = raw.parse::<Ipv6Addr>() {
            return Ok(TokenKind::Ip(IpAddr::V6(v6)));
        }
        if let Ok(ip) = raw.parse::<IpAddr>() {
            return Ok(TokenKind::Ip(ip));
        }
        return Err(tok_err(format!("invalid address literal '{}'", raw), pos));
    }

    if first.is_ascii_digit() {
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(tok_err(format!("invalid hex literal '{}'", raw), pos));
            }
            return match u64::from_str_radix(hex, 16) {
                Ok(v) => Ok(TokenKind::Int(v)),
                Err(_) => Err(tok_err(format!("hex literal out of range '{}'", raw), pos)),
            };
        }
        if raw.contains('.') {
            if let Ok(ip4) = raw.parse::<Ipv4Addr>() {
                return Ok(TokenKind::Ip(IpAddr::V4(ip4)));
            }
            if let Ok(f) = raw.parse::<f64>() {
                return Ok(TokenKind::Float(f));
            }
            return Err(tok_err(format!("invalid number literal '{}'", raw), pos));
        }
        return match raw.parse::<u64>() {
            Ok(v) => Ok(TokenKind::Int(v)),
            Err(_) => Err(tok_err(format!("invalid number literal '{}'", raw), pos)),
        };
    }

    if first.is_ascii_alphabetic() || first == '_' {
        let lower = raw.to_ascii_lowercase();
        return Ok(match lower.as_str() {
            "and" => TokenKind::And,
            "or" => TokenKind::Or,
            "not" => TokenKind::Not,
            "contains" => TokenKind::Contains,
            "matches" => TokenKind::Matches,
            "in" => TokenKind::In,
            // Wireshark word-form comparison operators.
            "eq" => TokenKind::Eq,
            "ne" => TokenKind::Ne,
            "lt" => TokenKind::Lt,
            "gt" => TokenKind::Gt,
            "le" => TokenKind::Le,
            "ge" => TokenKind::Ge,
            "true" => TokenKind::Bool(true),
            "false" => TokenKind::Bool(false),
            _ => TokenKind::Ident(raw.to_string()),
        });
    }

    Err(tok_err(format!("unexpected token '{}'", raw), pos))
}
