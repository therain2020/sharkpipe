//! Evaluator: matches a compiled filter AST against a `Packet`.

use super::ast::{
    BitOp, CmpOp, Expr, FuncKind, Literal, Operand, SetItem, Slice, ValueExpr,
};
use super::lexer::is_mac;
use crate::types::{Field, FieldValue, Packet};
use regex::Regex;
use std::cmp::Ordering;
use std::net::IpAddr;

/// A runtime value with its display string (used by `matches`).
#[derive(Debug, Clone)]
struct Val {
    value: FieldValue,
    display: String,
}

impl Val {
    fn from_field(f: &Field) -> Val {
        Val {
            value: f.value.clone(),
            display: f.display.clone(),
        }
    }

    fn from_value(value: FieldValue) -> Val {
        let display = default_display(&value);
        Val { value, display }
    }
}

fn default_display(v: &FieldValue) -> String {
    match v {
        FieldValue::Bool(b) => {
            if *b {
                "1".to_string()
            } else {
                "0".to_string()
            }
        }
        FieldValue::U64(n) => n.to_string(),
        FieldValue::I64(n) => n.to_string(),
        FieldValue::Float(f) => f.to_string(),
        FieldValue::Str(s) => s.clone(),
        FieldValue::Bytes(b) => format!("0x{}", crate::bytes::hex(b)),
    }
}

pub fn eval(expr: &Expr, packet: &Packet) -> bool {
    match expr {
        Expr::Or(a, b) => eval(a, packet) || eval(b, packet),
        Expr::And(a, b) => eval(a, packet) && eval(b, packet),
        Expr::Not(a) => !eval(a, packet),
        Expr::Protocol(name) => name == "frame" || packet.has_protocol(name),
        Expr::FieldExists(name) => packet.fields(name).next().is_some(),
        Expr::Truthy(ve) => eval_values(packet, ve)
            .iter()
            .any(|v| v.value.is_truthy()),
        Expr::Compare { lhs, op, rhs } => eval_compare(packet, lhs, *op, rhs),
        Expr::FrameSearch { op, rhs } => eval_frame_search(packet, *op, rhs),
    }
}

// ---------------------------------------------------------------------------
// Value-expression evaluation
// ---------------------------------------------------------------------------

fn eval_values(packet: &Packet, ve: &ValueExpr) -> Vec<Val> {
    match ve {
        ValueExpr::Field { name, slice } => {
            let vals: Vec<Val> = packet.fields(name).map(Val::from_field).collect();
            match slice {
                Some(s) => apply_slice(vals, s),
                None => vals,
            }
        }
        ValueExpr::Literal(lit) => literal_values(lit),
        ValueExpr::Bit(op, l, r) => {
            let lv = eval_values(packet, l);
            let rv = eval_values(packet, r);
            eval_bitwise(*op, &lv, &rv)
        }
        ValueExpr::Func { kind, arg } => {
            let av = eval_values(packet, arg);
            apply_func(*kind, &av)
        }
    }
}

fn literal_values(lit: &Literal) -> Vec<Val> {
    let v = match lit {
        Literal::Int(n) => FieldValue::U64(*n),
        Literal::Float(f) => FieldValue::Float(*f),
        Literal::Str(s) => FieldValue::Str(s.clone()),
        Literal::Bytes(b) => FieldValue::Bytes(b.clone()),
        Literal::Bool(b) => FieldValue::Bool(*b),
        Literal::Ip(ip) => FieldValue::Str(ip.to_string()),
        Literal::Mac(m) => FieldValue::Str(m.clone()),
        Literal::Regex { .. } => return Vec::new(),
    };
    vec![Val {
        value: v,
        display: String::new(),
    }]
    .into_iter()
    .map(|mut v| {
        v.display = default_display(&v.value);
        v
    })
    .collect()
}

fn as_int(v: &FieldValue) -> Option<i128> {
    match v {
        FieldValue::U64(n) => Some(*n as i128),
        FieldValue::I64(n) => Some(*n as i128),
        FieldValue::Bool(b) => Some(if *b { 1 } else { 0 }),
        _ => None,
    }
}

fn eval_bitwise(op: BitOp, l: &[Val], r: &[Val]) -> Vec<Val> {
    let mut out = Vec::new();
    for a in l {
        let Some(x) = as_int(&a.value) else { continue };
        for b in r {
            let Some(y) = as_int(&b.value) else { continue };
            let res = match op {
                BitOp::And => x & y,
                BitOp::Or => x | y,
                BitOp::Xor => x ^ y,
            };
            let value = if res >= 0 && res <= u64::MAX as i128 {
                FieldValue::U64(res as u64)
            } else {
                FieldValue::I64(res as i64)
            };
            out.push(Val::from_value(value));
        }
    }
    out
}

/// `len(x)` -> U64 char count (Str) or byte count (Bytes);
/// `upper(x)` / `lower(x)` -> Str.
fn apply_func(kind: FuncKind, vals: &[Val]) -> Vec<Val> {
    let mut out = Vec::new();
    for v in vals {
        match (kind, &v.value) {
            (FuncKind::Len, FieldValue::Str(s)) => {
                out.push(Val::from_value(FieldValue::U64(s.chars().count() as u64)));
            }
            (FuncKind::Len, FieldValue::Bytes(b)) => {
                out.push(Val::from_value(FieldValue::U64(b.len() as u64)));
            }
            (FuncKind::Upper, FieldValue::Str(s)) => {
                out.push(Val::from_value(FieldValue::Str(s.to_uppercase())));
            }
            (FuncKind::Lower, FieldValue::Str(s)) => {
                out.push(Val::from_value(FieldValue::Str(s.to_lowercase())));
            }
            _ => {}
        }
    }
    out
}

fn norm_index(i: i64, len: usize) -> Option<usize> {
    let n = len as i64;
    let k = if i < 0 { n + i } else { i };
    if k < 0 || k >= n {
        None
    } else {
        Some(k as usize)
    }
}

fn slice_bounds(len: usize, start: Option<i64>, stop: Option<i64>) -> Option<(usize, usize)> {
    let n = len as i64;
    let mut s = start.unwrap_or(0);
    if s < 0 {
        s += n;
    }
    let mut e = stop.unwrap_or(n);
    if e < 0 {
        e += n;
    }
    let s = s.clamp(0, n) as usize;
    let e = e.clamp(0, n) as usize;
    if s > e {
        None
    } else {
        Some((s, e))
    }
}

/// Slice/subscript semantics (documented in `ast::Slice`):
/// - `field[i]`: n-th occurrence when the field is multi-valued; for a
///   single-valued Str -> i-th char (giving a 1-char Str), for a single-valued
///   Bytes -> i-th byte (giving a 1-byte Bytes), for numeric -> occurrence 0.
///   Negative indices count from the end.
/// - `field[start:stop]`: char slice (Str) / byte slice (Bytes), Python-like
///   bounds with negative indices from the end and clamping.
fn apply_slice(vals: Vec<Val>, slice: &Slice) -> Vec<Val> {
    match slice {
        Slice::Index(i) => {
            if vals.len() > 1 {
                return norm_index(*i, vals.len())
                    .map(|k| vec![vals[k].clone()])
                    .unwrap_or_default();
            }
            let Some(v) = vals.first() else {
                return Vec::new();
            };
            match &v.value {
                FieldValue::Str(s) => {
                    let chars: Vec<char> = s.chars().collect();
                    norm_index(*i, chars.len())
                        .map(|k| {
                            vec![Val::from_value(FieldValue::Str(chars[k].to_string()))]
                        })
                        .unwrap_or_default()
                }
                FieldValue::Bytes(b) => norm_index(*i, b.len())
                    .map(|k| vec![Val::from_value(FieldValue::Bytes(vec![b[k]]))])
                    .unwrap_or_default(),
                _ => norm_index(*i, vals.len())
                    .map(|k| vec![vals[k].clone()])
                    .unwrap_or_default(),
            }
        }
        Slice::Range(start, stop) => vals
            .iter()
            .filter_map(|v| match &v.value {
                FieldValue::Str(s) => {
                    let chars: Vec<char> = s.chars().collect();
                    slice_bounds(chars.len(), *start, *stop).map(|(a, b)| {
                        Val::from_value(FieldValue::Str(chars[a..b].iter().collect::<String>()))
                    })
                }
                FieldValue::Bytes(data) => slice_bounds(data.len(), *start, *stop)
                    .map(|(a, b)| Val::from_value(FieldValue::Bytes(data[a..b].to_vec()))),
                _ => None,
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// Comparisons
// ---------------------------------------------------------------------------

fn eval_compare(packet: &Packet, lhs: &ValueExpr, op: CmpOp, rhs: &Operand) -> bool {
    let vals = eval_values(packet, lhs);
    match rhs {
        Operand::Literal(lit) => match op {
            CmpOp::Eq => vals.iter().any(|v| eq_literal(v, lit)),
            CmpOp::Ne => !vals.is_empty() && vals.iter().all(|v| !eq_literal(v, lit)),
            CmpOp::Lt | CmpOp::Gt | CmpOp::Le | CmpOp::Ge => vals
                .iter()
                .any(|v| ordering_matches(cmp_val_literal(v, lit), op)),
            CmpOp::Contains => vals.iter().any(|v| contains_literal(v, lit)),
            CmpOp::Matches => match lit {
                Literal::Regex { re } => vals.iter().any(|v| matches_regex(v, re)),
                _ => false,
            },
            CmpOp::In => false,
        },
        Operand::Set(items) => match op {
            CmpOp::Eq | CmpOp::In => vals
                .iter()
                .any(|v| items.iter().any(|it| set_item_matches(v, it))),
            CmpOp::Ne => {
                !vals.is_empty()
                    && vals
                        .iter()
                        .all(|v| !items.iter().any(|it| set_item_matches(v, it)))
            }
            _ => false,
        },
        Operand::Field(other) => {
            let Some(lhs) = vals.first() else {
                return false;
            };
            let Some(rhs_f) = packet.fields(other).next() else {
                return false;
            };
            let rhs_v = Val::from_field(rhs_f);
            match op {
                CmpOp::Eq => values_equal(lhs, &rhs_v),
                CmpOp::Ne => !values_equal(lhs, &rhs_v),
                CmpOp::Lt | CmpOp::Gt | CmpOp::Le | CmpOp::Ge => {
                    ordering_matches(cmp_values(&lhs.value, &rhs_v.value), op)
                }
                _ => false,
            }
        }
    }
}

fn eval_frame_search(packet: &Packet, op: CmpOp, rhs: &Operand) -> bool {
    let Operand::Literal(lit) = rhs else {
        return false;
    };
    let mut fields = packet.layers.iter().flat_map(|l| l.fields.iter());
    match op {
        CmpOp::Contains => fields.any(|f| {
            let v = Val::from_field(f);
            contains_literal(&v, lit)
        }),
        CmpOp::Matches => match lit {
            Literal::Regex { re } => fields.any(|f| {
                let v = Val::from_field(f);
                matches_regex(&v, re)
            }),
            _ => false,
        },
        _ => false,
    }
}

fn set_item_matches(v: &Val, item: &SetItem) -> bool {
    match item {
        SetItem::Single(l) => eq_literal(v, l),
        SetItem::Range(lo, hi) => {
            let ge_lo = matches!(
                cmp_val_literal(v, lo),
                Some(Ordering::Greater) | Some(Ordering::Equal)
            );
            let le_hi = matches!(
                cmp_val_literal(v, hi),
                Some(Ordering::Less) | Some(Ordering::Equal)
            );
            ge_lo && le_hi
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
    if let (Ok(ia), Ok(ib)) = (a.trim().parse::<IpAddr>(), b.trim().parse::<IpAddr>()) {
        return ia == ib;
    }
    if is_mac(a) && is_mac(b) {
        return a.eq_ignore_ascii_case(b);
    }
    false
}

fn eq_literal(v: &Val, lit: &Literal) -> bool {
    match (&v.value, lit) {
        (FieldValue::U64(x), Literal::Int(n)) => *x == *n,
        (FieldValue::I64(x), Literal::Int(n)) => (*x as i128) == (*n as i128),
        (FieldValue::Float(x), Literal::Int(n)) => *x == *n as f64,
        (FieldValue::U64(x), Literal::Float(f)) => *x as f64 == *f,
        (FieldValue::I64(x), Literal::Float(f)) => *x as f64 == *f,
        (FieldValue::Float(x), Literal::Float(f)) => *x == *f,
        (FieldValue::Bool(x), Literal::Bool(b)) => *x == *b,
        (FieldValue::Bool(x), Literal::Int(n)) => match *n {
            1 => *x,
            0 => !*x,
            _ => false,
        },
        (FieldValue::U64(x), Literal::Bool(b)) => match *b {
            true => *x == 1,
            false => *x == 0,
        },
        (FieldValue::I64(x), Literal::Bool(b)) => match *b {
            true => *x == 1,
            false => *x == 0,
        },
        (FieldValue::Str(s), Literal::Str(l)) => str_eq(s, l),
        (FieldValue::Str(s), Literal::Ip(ip)) => match s.trim().parse::<IpAddr>() {
            Ok(fip) => fip == *ip,
            Err(_) => s.eq_ignore_ascii_case(&ip.to_string()),
        },
        (FieldValue::Str(s), Literal::Mac(m)) => s.eq_ignore_ascii_case(m),
        (FieldValue::Bytes(b), Literal::Str(l)) => b.as_slice() == l.as_bytes(),
        (FieldValue::Bytes(b), Literal::Bytes(l)) => b == l,
        (FieldValue::Str(s), Literal::Bytes(l)) => s.as_bytes() == l.as_slice(),
        _ => false,
    }
}

fn contains_literal(v: &Val, lit: &Literal) -> bool {
    match (&v.value, lit) {
        (FieldValue::Str(s), Literal::Str(l)) => s.contains(l.as_str()),
        (FieldValue::Bytes(b), Literal::Str(l)) => bytes_contain(b, l.as_bytes()),
        (FieldValue::Bytes(b), Literal::Bytes(l)) => bytes_contain(b, l),
        (FieldValue::Str(s), Literal::Bytes(l)) => bytes_contain(s.as_bytes(), l),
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

fn matches_regex(v: &Val, re: &Regex) -> bool {
    if re.is_match(&v.display) {
        return true;
    }
    if let FieldValue::Str(s) = &v.value {
        if re.is_match(s) {
            return true;
        }
    }
    if let FieldValue::Bytes(b) = &v.value {
        if re.is_match(&String::from_utf8_lossy(b)) {
            return true;
        }
    }
    false
}

fn cmp_val_literal(v: &Val, lit: &Literal) -> Option<Ordering> {
    match (&v.value, lit) {
        (FieldValue::U64(x), Literal::Int(n)) => Some(x.cmp(n)),
        (FieldValue::I64(x), Literal::Int(n)) => Some((*x as i128).cmp(&(*n as i128))),
        (FieldValue::Float(x), Literal::Int(n)) => x.partial_cmp(&(*n as f64)),
        (FieldValue::Float(x), Literal::Float(f)) => x.partial_cmp(f),
        (FieldValue::U64(x), Literal::Float(f)) => (*x as f64).partial_cmp(f),
        (FieldValue::I64(x), Literal::Float(f)) => (*x as f64).partial_cmp(f),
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

fn values_equal(a: &Val, b: &Val) -> bool {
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
