//! SMTP stream dissection (line-oriented command/response + DATA phase).

use crate::stream::{ByteStream, StreamEvent};
use crate::types::FieldValue;

const PROTO: &str = "smtp";
const NAME: &str = "SMTP";

pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_client(c2s, out);
    dissect_server(s2c, out);
}

/// Complete line at `start`: returns (content_end sans CR/LF, next_line_start).
fn next_line(p: &[u8], start: usize) -> Option<(usize, usize)> {
    if start >= p.len() {
        return None;
    }
    let rel = p[start..].iter().position(|&c| c == b'\n')?;
    let nl = start + rel;
    let mut line_end = nl;
    if line_end > start && p[line_end - 1] == b'\r' {
        line_end -= 1;
    }
    Some((line_end, nl + 1))
}

fn printable(line: &[u8]) -> bool {
    line.iter().all(|&c| c == b'\t' || (0x20..=0x7e).contains(&c))
}

fn extract_addr(arg: &str, keyword: &str) -> Option<String> {
    let (k, rest) = arg.split_once(':')?;
    if !k.trim().eq_ignore_ascii_case(keyword) {
        return None;
    }
    let rest = rest.trim();
    if let Some(start) = rest.find('<') {
        if let Some(rel_end) = rest[start + 1..].find('>') {
            return Some(rest[start + 1..start + 1 + rel_end].to_string());
        }
    }
    let first = rest.split_whitespace().next().unwrap_or("");
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

fn parse_email_headers(data: &[u8], ev: &mut StreamEvent) {
    let mut from: Option<String> = None;
    let mut to: Option<String> = None;
    let mut subject: Option<String> = None;
    let mut pos = 0usize;
    while pos < data.len() {
        let Some((le, nx)) = next_line(data, pos) else {
            break;
        };
        let line = &data[pos..le];
        pos = nx;
        if line.is_empty() {
            break; // end of headers
        }
        let text = String::from_utf8_lossy(line);
        if let Some((name, value)) = text.split_once(':') {
            let value = value.trim().to_string();
            match name.trim().to_ascii_lowercase().as_str() {
                "from" if from.is_none() => from = Some(value),
                "to" if to.is_none() => to = Some(value),
                "subject" if subject.is_none() => subject = Some(value),
                _ => {}
            }
        }
    }
    if let Some(v) = from {
        ev.field("smtp.from", "From", FieldValue::Str(v.clone()), v);
    }
    if let Some(v) = to {
        ev.field("smtp.to", "To", FieldValue::Str(v.clone()), v);
    }
    if let Some(v) = subject {
        ev.field("smtp.subject", "Subject", FieldValue::Str(v.clone()), v);
    }
}

fn dissect_client(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let p = &stream.bytes;
    let mut pos = 0usize;
    while pos < p.len() {
        let Some((line_end, next)) = next_line(p, pos) else {
            break;
        };
        let line = &p[pos..line_end];
        if line.is_empty() || !printable(line) {
            break; // binary garbage: stop direction
        }
        let text = String::from_utf8_lossy(line).trim_end().to_string();
        let mut parts = text.splitn(2, ' ');
        let verb = parts.next().unwrap_or("").to_ascii_uppercase();
        let arg = parts.next().unwrap_or("").trim().to_string();
        if verb.is_empty() {
            break;
        }
        let Some(frame) = stream.completing_frame(next) else {
            break;
        };
        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        ev.field(
            "smtp.request.command",
            "Command",
            FieldValue::Str(verb.clone()),
            verb.clone(),
        );
        if !arg.is_empty() {
            ev.field(
                "smtp.req.arg",
                "Command Parameter",
                FieldValue::Str(arg.clone()),
                arg.clone(),
            );
        }
        if verb == "MAIL" {
            if let Some(addr) = extract_addr(&arg, "FROM") {
                ev.field("smtp.from", "From", FieldValue::Str(addr.clone()), addr);
            }
        } else if verb == "RCPT" {
            if let Some(addr) = extract_addr(&arg, "TO") {
                ev.field("smtp.to", "To", FieldValue::Str(addr.clone()), addr);
            }
        }
        ev.set_info(text);
        out.push(ev);
        pos = next;

        if verb == "DATA" {
            // Data phase: lines until a lone "." line.
            let data_start = pos;
            loop {
                let Some((dle, dnext)) = next_line(p, pos) else {
                    pos = p.len();
                    break;
                };
                let dline = &p[pos..dle];
                if dline == b"." {
                    let data = &p[data_start..pos];
                    if let Some(dframe) = stream.completing_frame(dnext) {
                        let mut dev = StreamEvent::new(dframe, PROTO, NAME);
                        dev.field(
                            "smtp.data.len",
                            "Data Length",
                            FieldValue::U64(data.len() as u64),
                            data.len().to_string(),
                        );
                        parse_email_headers(data, &mut dev);
                        dev.set_info(format!("SMTP DATA message ({} bytes)", data.len()));
                        out.push(dev);
                    }
                    pos = dnext;
                    break;
                }
                pos = dnext;
            }
        }
    }
}

fn dissect_server(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let p = &stream.bytes;
    let mut pos = 0usize;
    while pos < p.len() {
        let Some((line_end, next)) = next_line(p, pos) else {
            break;
        };
        let line = &p[pos..line_end];
        if line.len() < 3 || !printable(line) || !line[..3].iter().all(|c| c.is_ascii_digit()) {
            break; // binary garbage: stop direction
        }
        // Gather a multi-line reply (lines with '-' after the code) until the
        // final line (space or end-of-line after the code).
        let mut texts: Vec<String> = Vec::new();
        let mut cur_line = line.to_vec();
        let mut cur_next = next;
        let code: u64;
        loop {
            let s = String::from_utf8_lossy(&cur_line).trim_end().to_string();
            let param = if s.len() > 4 {
                s[4..].trim_start().to_string()
            } else {
                String::new()
            };
            texts.push(param);
            let sep = cur_line.get(3).copied();
            if sep == Some(b'-') {
                let Some((nle, nnx)) = next_line(p, cur_next) else {
                    return; // incomplete continuation
                };
                let next_line_bytes = &p[cur_next..nle];
                if next_line_bytes.len() < 3
                    || !printable(next_line_bytes)
                    || !next_line_bytes[..3].iter().all(|c| c.is_ascii_digit())
                {
                    return;
                }
                cur_line = next_line_bytes.to_vec();
                cur_next = nnx;
                continue;
            }
            code = s[..3].parse::<u64>().unwrap_or(0);
            break;
        }
        let parameter = texts
            .iter()
            .filter(|t| !t.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        let Some(frame) = stream.completing_frame(cur_next) else {
            return;
        };
        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        ev.field(
            "smtp.response.code",
            "Response Code",
            FieldValue::U64(code),
            code.to_string(),
        );
        ev.field(
            "smtp.response.parameter",
            "Response Parameter",
            FieldValue::Str(parameter.clone()),
            parameter.clone(),
        );
        let info = if parameter.is_empty() {
            code.to_string()
        } else {
            format!("{} {}", code, parameter)
        };
        ev.set_info(info);
        out.push(ev);
        pos = cur_next;
    }
}
