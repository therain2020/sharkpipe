use super::{data, Ctx, PacketBuilder};
use crate::types::FieldValue;

const MAX_HEADERS: usize = 64;
const MAX_LINE_LEN: usize = 8192;

const METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

/// Return (line_str_end, next_line_start) for the line starting at `start`.
/// `line_str_end` excludes the trailing CR/LF. None if no data at `start`.
fn next_line(p: &[u8], start: usize) -> Option<(usize, usize, bool)> {
    if start >= p.len() {
        return None;
    }
    let window_end = (start + MAX_LINE_LEN).min(p.len());
    let mut line_end = p.len();
    let mut next = p.len();
    let mut complete = false;
    for (i, &c) in p[start..window_end].iter().enumerate() {
        if c == b'\n' {
            line_end = start + i;
            next = start + i + 1;
            complete = true;
            break;
        }
    }
    if line_end > start && p[line_end - 1] == b'\r' {
        line_end -= 1;
    }
    Some((line_end, next, complete))
}

fn parse_headers(p: &[u8], start: usize) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    let mut pos = start;
    for _ in 0..MAX_HEADERS {
        let (line_end, next, complete) = match next_line(p, pos) {
            Some(v) => v,
            None => break,
        };
        let line = &p[pos..line_end];
        pos = next;
        if line.is_empty() {
            break;
        }
        if let Some(colon) = line.iter().position(|&c| c == b':') {
            let name = String::from_utf8_lossy(&line[..colon])
                .trim()
                .to_ascii_lowercase();
            let value = String::from_utf8_lossy(&line[colon + 1..])
                .trim()
                .to_string();
            headers.push((name, value));
        }
        if !complete {
            break;
        }
    }
    headers
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let p = &frame[off..end];

    let is_response = p.starts_with(b"HTTP/1.");
    let is_request = !is_response && METHODS.iter().any(|m| p.starts_with(m));
    if !is_response && !is_request {
        data::dissect(ctx, frame, off, b);
        return;
    }

    b.layer("http", "Hypertext Transfer Protocol", off, end);

    if is_response {
        let (line_end, next, _) = next_line(p, 0).unwrap_or((p.len(), p.len(), false));
        let first = String::from_utf8_lossy(&p[..line_end]).into_owned();
        let mut parts = first.splitn(3, ' ');
        let version = parts.next().unwrap_or("").to_string();
        let code_str = parts.next().unwrap_or("").to_string();
        let phrase = parts.next().unwrap_or("").to_string();
        let code: u64 = code_str.parse().unwrap_or(0);

        b.field(
            "http.response.code",
            "Status Code",
            FieldValue::U64(code),
            code.to_string(),
        );
        b.field(
            "http.response.phrase",
            "Response Phrase",
            FieldValue::Str(phrase.clone()),
            phrase.clone(),
        );

        let headers = parse_headers(p, next);
        if let Some(v) = header_value(&headers, "host") {
            b.field("http.host", "Host", FieldValue::Str(v.to_string()), v.to_string());
        }
        if let Some(v) = header_value(&headers, "server") {
            b.field("http.server", "Server", FieldValue::Str(v.to_string()), v.to_string());
        }
        let mut content_type: Option<String> = None;
        if let Some(v) = header_value(&headers, "content-type") {
            content_type = Some(v.to_string());
            b.field(
                "http.content_type",
                "Content-Type",
                FieldValue::Str(v.to_string()),
                v.to_string(),
            );
        }
        if let Some(v) = header_value(&headers, "content-length") {
            if let Ok(len) = v.trim().parse::<u64>() {
                b.field(
                    "http.content_length",
                    "Content-Length",
                    FieldValue::U64(len),
                    len.to_string(),
                );
            }
        }
        if let Some(v) = header_value(&headers, "authorization") {
            b.field(
                "http.authorization",
                "Authorization",
                FieldValue::Str(v.to_string()),
                v.to_string(),
            );
        }
        if let Some(v) = header_value(&headers, "user-agent") {
            b.field(
                "http.user_agent",
                "User-Agent",
                FieldValue::Str(v.to_string()),
                v.to_string(),
            );
        }

        let mut info = format!("{} {} {}", version, code, phrase);
        info = info.trim_end().to_string();
        if let Some(ct) = content_type {
            info.push_str(&format!("  ({})", ct));
        }
        b.set_info(info);
    } else {
        let (line_end, next, _) = next_line(p, 0).unwrap_or((p.len(), p.len(), false));
        let first = String::from_utf8_lossy(&p[..line_end]).into_owned();
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let uri = parts.next().unwrap_or("").to_string();
        let version = parts.next().unwrap_or("").to_string();

        b.field(
            "http.request.method",
            "Request Method",
            FieldValue::Str(method.clone()),
            method.clone(),
        );
        b.field(
            "http.request.uri",
            "Request URI",
            FieldValue::Str(uri.clone()),
            uri.clone(),
        );
        b.field(
            "http.request.version",
            "Request Version",
            FieldValue::Str(version.clone()),
            version.clone(),
        );

        let headers = parse_headers(p, next);
        if let Some(v) = header_value(&headers, "host") {
            b.field("http.host", "Host", FieldValue::Str(v.to_string()), v.to_string());
        }
        if let Some(v) = header_value(&headers, "user-agent") {
            b.field(
                "http.user_agent",
                "User-Agent",
                FieldValue::Str(v.to_string()),
                v.to_string(),
            );
        }
        if let Some(v) = header_value(&headers, "content-length") {
            if let Ok(len) = v.trim().parse::<u64>() {
                b.field(
                    "http.content_length",
                    "Content-Length",
                    FieldValue::U64(len),
                    len.to_string(),
                );
            }
        }
        if let Some(v) = header_value(&headers, "authorization") {
            b.field(
                "http.authorization",
                "Authorization",
                FieldValue::Str(v.to_string()),
                v.to_string(),
            );
        }
        if let Some(v) = header_value(&headers, "content-type") {
            b.field(
                "http.content_type",
                "Content-Type",
                FieldValue::Str(v.to_string()),
                v.to_string(),
            );
        }

        b.set_info(format!("{} {} {} ", method, uri, version));
    }
}
