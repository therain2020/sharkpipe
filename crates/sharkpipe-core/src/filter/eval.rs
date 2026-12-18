//! Evaluator: matches a compiled filter AST against a `Packet`.

use super::ast::{CmpOp, Expr, Literal, Operand};
use super::lexer::is_mac;
use crate::types::{Field, FieldValue, Packet};
use regex::Regex;
use std::cmp::Ordering;
use std::net::IpAddr;

pub fn eval(expr: &Expr, packet: &Packet) -> bool {
    match expr {
        Expr::Or(a, b) => eval(a, packet) || eval(b, packet),
        Expr::And(a, b) => eval(a, packet) && eval(b, packet),
        Expr::Not(a) => !eval(a, packet),
        Expr::Protocol(name) => name == "frame" || packet.has_protocol(name),
        Expr::FieldExists(name) => packet.fields(name).next().is_some(),
        Expr::Compare {
            field,
            op,
            operand,
        } => eval_compare(packet, field, *op, operand),
    }
}

fn eval_compare(packet: &Packet, field: &str, op: CmpOp, operand: &Operand) -> bool {
    match operand {
        Operand::Literal(lit) => match op {
            CmpOp::Eq => packet.fields(field).any(|f| eq_literal(f, lit)),
            CmpOp::Ne => {
                let mut any = false;
                for f in packet.fields(field) {
                    any = true;
                    if eq_literal(f, lit) {
                        return false;
                    }
                }
                any
            }
            CmpOp::Lt | CmpOp::Gt | CmpOp::Le | CmpOp::Ge => {
                packet.fields(field).any(|f| {
                    ordering_matches(cmp_field_literal(f, lit), op)
                })
            }
            CmpOp::Contains => packet.fields(field).any(|f| contains_literal(f, lit)),
            CmpOp::Matches => match lit {
                Literal::Regex { re, .. } => {
                    packet.fields(field).any(|f| matches_regex(f, re))
                }
                _ => false,
            },
            CmpOp::In => false,
        },
        Operand::Set(lits) => match op {
            CmpOp::Eq | CmpOp::In => {
                packet.fields(field).any(|f| lits.iter().any(|l| eq_literal(f, l)))
            }
            CmpOp::Ne => {
                let mut any = false;
                for f in packet.fields(field) {
                    any = true;
                    if lits.iter().any(|l| eq_literal(f, l)) {
                        return false;
                    }
                }
                any
            }
            _ => false,
        },
        Operand::Field(other) => {
            let Some(lhs) = packet.fields(field).next() else {
                return false;
            };
            let Some(rhs) = packet.fields(other).next() else {
                return false;
            };
            match op {
                CmpOp::Eq => values_equal(lhs, rhs),
                CmpOp::Ne => !values_equal(lhs, rhs),
                CmpOp::Lt | CmpOp::Gt | CmpOp::Le | CmpOp::Ge => {
                    ordering_matches(cmp_values(&lhs.value, &rhs.value), op)
                }
                _ => false,
            }
        }
    }
}

fn ordering_matches(ord: Option<Ordering>, op: CmpOp) -> bool {
    match (ord, op) {
        (Some(o), CmpOp::Lt) => o == Ordering::Less,
        (Some(o), CmpOp::Gt) => o == Ordering::Greater,
        (Some(o), CmpOp::Le) => o != Ordering::Greater,
        (Some(o), CmpOp::Ge) => o != Ordering::Less,
        _ => false,
    }
}

/// String equality with IP/MAC normalization fallbacks.
fn str_eq(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ia), Ok(ib)) = (
        a.trim().parse::<IpAddr>(),
        b.trim().parse::<IpAddr>(),
    ) {
        return ia == ib;
    }
    if is_mac(a) && is_mac(b) {
        return a.eq_ignore_ascii_case(b);
    }
    false
}

fn eq_literal(field: &Field, lit: &Literal) -> bool {
    match (&field.value, lit) {
        (FieldValue::U64(v), Literal::Int(n)) => *v == *n,
        (FieldValue::I64(v), Literal::Int(n)) => (*v as i128) == (*n as i128),
        (FieldValue::Float(v), Literal::Int(n)) => *v == *n as f64,
        (FieldValue::U64(v), Literal::Float(f)) => *v as f64 == *f,
        (FieldValue::I64(v), Literal::Float(f)) => *v as f64 == *f,
        (FieldValue::Float(v), Literal::Float(f)) => *v == *f,
        (FieldValue::Bool(v), Literal::Bool(b)) => *v == *b,
        (FieldValue::Bool(v), Literal::Int(n)) => match *n {
            1 => *v,
            0 => !*v,
            _ => false,
        },
        (FieldValue::U64(v), Literal::Bool(b)) => match *b {
            true => *v == 1,
            false => *v == 0,
        },
        (FieldValue::I64(v), Literal::Bool(b)) => match *b {
            true => *v == 1,
            false => *v == 0,
        },
        (FieldValue::Str(s), Literal::Str(l)) => str_eq(s, l),
        (FieldValue::Str(s), Literal::Ip(ip)) => match s.trim().parse::<IpAddr>() {
            Ok(fip) => fip == *ip,
            Err(_) => s.eq_ignore_ascii_case(&ip.to_string()),
        },
        (FieldValue::Str(s), Literal::Mac(m)) => s.eq_ignore_ascii_case(m),
        (FieldValue::Bytes(b), Literal::Str(l)) => b.as_slice() == l.as_bytes(),
        _ => false,
    }
}

fn contains_literal(field: &Field, lit: &Literal) -> bool {
    match (&field.value, lit) {
        (FieldValue::Str(s), Literal::Str(l)) => s.contains(l.as_str()),
        (FieldValue::Bytes(b), Literal::Str(l)) => bytes_contain(b, l.as_bytes()),
        _ => false,
    }
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn matches_regex(field: &Field, re: &Regex) -> bool {
    if re.is_match(&field.display) {
        return true;
    }
    if let FieldValue::Str(s) = &field.value {
        if re.is_match(s) {
            return true;
        }
    }
    false
}

fn cmp_field_literal(field: &Field, lit: &Literal) -> Option<Ordering> {
    match (&field.value, lit) {
        (FieldValue::U64(v), Literal::Int(n)) => Some(v.cmp(n)),
        (FieldValue::I64(v), Literal::Int(n)) => Some((*v as i128).cmp(&(*n as i128))),
        (FieldValue::Float(v), Literal::Int(n)) => v.partial_cmp(&(*n as f64)),
        (FieldValue::Float(v), Literal::Float(f)) => v.partial_cmp(f),
        (FieldValue::U64(v), Literal::Float(f)) => (*v as f64).partial_cmp(f),
        (FieldValue::I64(v), Literal::Float(f)) => (*v as f64).partial_cmp(f),
        _ => None,
    }
}

fn cmp_values(a: &FieldValue, b: &FieldValue) -> Option<Ordering> {
    match (a, b) {
        (FieldValue::U64(x), FieldValue::U64(y)) => Some(x.cmp(y)),
        (FieldValue::I64(x), FieldValue::I64(y)) => Some(x.cmp(y)),
        (FieldValue::U64(x), FieldValue::I64(y)) => Some((*x as i128).cmp(&(*y as i128))),
        (FieldValue::I64(x), FieldValue::U64(y)) => Some((*x as i128).cmp(&(*y as i128))),
        (FieldValue::Float(x), FieldValue::Float(y)) => x.partial_cmp(y),
        (FieldValue::U64(x), FieldValue::Float(y)) => (*x as f64).partial_cmp(y),
        (FieldValue::I64(x), FieldValue::Float(y)) => (*x as f64).partial_cmp(y),
        (FieldValue::Float(x), FieldValue::U64(y)) => x.partial_cmp(&(*y as f64)),
        (FieldValue::Float(x), FieldValue::I64(y)) => x.partial_cmp(&(*y as f64)),
        _ => None,
    }
}

fn values_equal(a: &Field, b: &Field) -> bool {
    match (&a.value, &b.value) {
        (FieldValue::Bool(x), FieldValue::Bool(y)) => x == y,
        (FieldValue::Str(x), FieldValue::Str(y)) => str_eq(x, y),
        (FieldValue::Bytes(x), FieldValue::Bytes(y)) => x == y,
        (FieldValue::Bool(x), FieldValue::U64(y)) => (*y == 1 && *x) || (*y == 0 && !*x),
        (FieldValue::U64(x), FieldValue::Bool(y)) => (*x == 1 && *y) || (*x == 0 && !*y),
        (FieldValue::Bool(x), FieldValue::I64(y)) => (*y == 1 && *x) || (*y == 0 && !*x),
        (FieldValue::I64(x), FieldValue::Bool(y)) => (*x == 1 && *y) || (*x == 0 && !*y),
        _ => matches!(cmp_values(&a.value, &b.value), Some(Ordering::Equal)),
    }
}
