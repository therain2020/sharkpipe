//! FTP (RFC 959) control-channel stream dissection (TCP port 21).
//!
//! Client commands (`CMD [ARG]\r\n`) become `ftp.request.command` /
//! `ftp.request.arg` fields; server replies (`NNN text\r\n`, including
//! multi-line `NNN-...` continuations terminated by a line starting `NNN `)
//! become `ftp.response.code` / `ftp.response.arg` fields. For a multi-line
//! reply the text of every line (after the 4-byte `NNN-` / `NNN ` prefix) is
//! joined with single spaces into `ftp.response.arg`, and the event is emitted
//! on the frame where the final line completes. Unparseable lines are skipped.

use crate::stream::{ByteStream, StreamEvent};
use crate::types::FieldValue;

const PROTO: &str = "ftp";
const NAME: &str = "File Transfer Protocol";

pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_commands(c2s, out);
    dissect_replies(s2c, out);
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
    line.iter()
        .all(|&c| c == b'\t' || (c >= 0x20 && c != 0x7f))
}

fn dissect_commands(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let p = &stream.bytes;
    let mut pos = 0usize;
    while pos < p.len() {
        let Some((line_end, next)) = next_line(p, pos) else {
            break;
        };
        let line = &p[pos..line_end];
        pos = next;
        if line.is_empty() || !printable(line) {
            continue; // skip unparseable line
        }
        let text = String::from_utf8_lossy(line);
        let text = text.trim_end_matches('\r');
        let mut parts = text.splitn(2, ' ');
        let cmd = parts.next().unwrap_or("");
        // FTP commands are alphabetic verbs; anything else is not a command.
        if cmd.is_empty() || !cmd.bytes().all(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        let arg = parts.next().unwrap_or("").trim().to_string();
        let Some(frame) = stream.completing_frame(next) else {
            break;
        };
        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        ev.field(
            "ftp.request.command",
            "Command",
            FieldValue::Str(cmd.to_string()),
            cmd.to_string(),
        );
        ev.field(
            "ftp.request.arg",
            "Argument",
            FieldValue::Str(arg.clone()),
            arg.clone(),
        );
        let info = if arg.is_empty() {
            cmd.to_string()
        } else {
            format!("{} {}", cmd, arg)
        };
        ev.set_info(info);
        out.push(ev);
    }
}

/// Parse a reply code line. Returns (code, is_continuation) when the line
/// starts with three digits optionally followed by `-` (continuation) or a
/// space (final line).
fn parse_code(line: &[u8]) -> Option<(u64, bool)> {
    if line.len() < 3 || !line[..3].iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let code = String::from_utf8_lossy(&line[..3]).parse::<u64>().ok()?;
    let cont = match line.get(3).copied() {
        None => false,
        Some(b'-') => true,
        Some(b' ') => false,
        Some(_) => return None,
    };
    Some((code, cont))
}

fn reply_text(line: &[u8]) -> String {
    if line.len() > 4 {
        String::from_utf8_lossy(&line[4..]).trim().to_string()
    } else {
        String::new()
    }
}

fn dissect_replies(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let p = &stream.bytes;
    let mut pos = 0usize;
    while pos < p.len() {
        let Some((line_end, next)) = next_line(p, pos) else {
            break;
        };
        let line = &p[pos..line_end];
        if line.is_empty() || !printable(line) {
            pos = next;
            continue;
        }
        let Some((code, cont)) = parse_code(line) else {
            pos = next;
            continue;
        };
        let mut texts: Vec<String> = Vec::new();
        texts.push(reply_text(line));
        let mut final_end = next;
        if cont {
            let mut cur = next;
            let mut complete = false;
            loop {
                let Some((lle, lnext)) = next_line(p, cur) else {
                    break;
                };
                let l = &p[cur..lle];
                if !printable(l) {
                    break;
                }
                let Some((lcode, lcont)) = parse_code(l) else {
                    break;
                };
                if lcode != code {
                    break;
                }
                texts.push(reply_text(l));
                cur = lnext;
                if !lcont {
                    final_end = cur;
                    complete = true;
                    break;
                }
            }
            if !complete {
                // Unterminated or malformed multi-line reply: stop this direction.
                break;
            }
        }
        let arg = texts
            .iter()
            .filter(|t| !t.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        let Some(frame) = stream.completing_frame(final_end) else {
            break;
        };
        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        ev.field(
            "ftp.response.code",
            "Response Code",
            FieldValue::U64(code),
            code.to_string(),
        );
        ev.field(
            "ftp.response.arg",
            "Response Arg",
            FieldValue::Str(arg.clone()),
            arg.clone(),
        );
        let info = if arg.is_empty() {
            code.to_string()
        } else {
            format!("{} {}", code, arg)
        };
        ev.set_info(info);
        out.push(ev);
        pos = final_end;
    }
}
