use super::{data, Ctx, PacketBuilder};
use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};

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

// ---------- stream-level dissection (v0.2 M9b) ----------

/// Where WebSocket framing begins in each direction after an HTTP 101 upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebSocketUpgrade {
    pub c2s_offset: usize,
    pub s2c_offset: usize,
}

#[derive(Debug, Clone, Default)]
pub struct HttpStreamOutcome {
    pub websocket: Option<WebSocketUpgrade>,
}

const METHOD_NAMES: &[&str] = &[
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];

/// Complete line at `start`: returns (content_end sans CR/LF, next_line_start).
fn complete_line(p: &[u8], start: usize) -> Option<(usize, usize)> {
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

enum ParseErr {
    Incomplete,
    Malformed,
}

struct ParsedHttp {
    method: String,
    uri: String,
    version: String,
    code: u64,
    phrase: String,
    headers: Vec<(String, String)>,
    head_end: usize,
    end: usize,
    content_length: Option<u64>,
}

/// Parse a chunked body starting at `pos`; returns offset just past the trailers.
fn chunked_body_end(p: &[u8], mut pos: usize) -> Result<usize, ParseErr> {
    loop {
        let (line_end, next) = complete_line(p, pos).ok_or(ParseErr::Incomplete)?;
        let line = &p[pos..line_end];
        if line.len() > MAX_LINE_LEN {
            return Err(ParseErr::Malformed);
        }
        let size_part = line.split(|&c| c == b';').next().unwrap_or(&[]);
        let size_str = std::str::from_utf8(size_part)
            .map_err(|_| ParseErr::Malformed)?
            .trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| ParseErr::Malformed)?;
        pos = next;
        if size == 0 {
            // Skip optional trailers until the terminating empty line.
            loop {
                let (tle, tnx) = complete_line(p, pos).ok_or(ParseErr::Incomplete)?;
                let empty = tle == pos;
                pos = tnx;
                if empty {
                    return Ok(pos);
                }
            }
        }
        let after_data = pos.checked_add(size).ok_or(ParseErr::Malformed)?;
        if after_data > p.len() {
            return Err(ParseErr::Incomplete);
        }
        pos = after_data;
        if pos < p.len() && p[pos] == b'\r' {
            pos += 1;
        }
        if pos >= p.len() {
            return Err(ParseErr::Incomplete);
        }
        if p[pos] != b'\n' {
            return Err(ParseErr::Malformed);
        }
        pos += 1;
    }
}

fn parse_http_message(p: &[u8], start: usize, expect_response: bool) -> Result<ParsedHttp, ParseErr> {
    let (line_end, next) = complete_line(p, start).ok_or(ParseErr::Incomplete)?;
    if line_end - start > MAX_LINE_LEN {
        return Err(ParseErr::Malformed);
    }
    let first = String::from_utf8_lossy(&p[start..line_end]).into_owned();

    let (is_response, method, uri, version, code, phrase) = if expect_response {
        if !first.starts_with("HTTP/1.") {
            return Err(ParseErr::Malformed);
        }
        let mut parts = first.splitn(3, ' ');
        let version = parts.next().unwrap_or("").to_string();
        let code_str = parts.next().unwrap_or("");
        let phrase = parts.next().unwrap_or("").to_string();
        let code: u64 = code_str.parse().map_err(|_| ParseErr::Malformed)?;
        (true, String::new(), String::new(), version, code, phrase)
    } else {
        if first.starts_with("HTTP/1.") {
            return Err(ParseErr::Malformed);
        }
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let uri = parts.next().unwrap_or("").to_string();
        let version = parts.next().unwrap_or("").to_string();
        if !METHOD_NAMES.contains(&method.as_str()) || !version.starts_with("HTTP/1.") {
            return Err(ParseErr::Malformed);
        }
        (false, method, uri, version, 0, String::new())
    };

    // Headers until the empty line.
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut pos = next;
    let head_end;
    loop {
        let (le, nx) = complete_line(p, pos).ok_or(ParseErr::Incomplete)?;
        if le - pos > MAX_LINE_LEN {
            return Err(ParseErr::Malformed);
        }
        if le == pos {
            head_end = nx;
            break;
        }
        let line = &p[pos..le];
        if let Some(colon) = line.iter().position(|&c| c == b':') {
            if headers.len() >= MAX_HEADERS {
                return Err(ParseErr::Malformed);
            }
            let name = String::from_utf8_lossy(&line[..colon])
                .trim()
                .to_ascii_lowercase();
            let value = String::from_utf8_lossy(&line[colon + 1..])
                .trim()
                .to_string();
            headers.push((name, value));
        }
        pos = nx;
    }

    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let content_length = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.trim().parse::<u64>().ok());
    let no_body = is_response && (code / 100 == 1 || code == 204 || code == 304);

    // Choice: a response without Content-Length / chunked is treated as having
    // no body (close-delimited bodies are not supported). Chunked bodies are
    // parsed structurally; an ambiguous/invalid chunk stream stops the direction.
    let end = if no_body {
        head_end
    } else if chunked {
        chunked_body_end(p, head_end)?
    } else if let Some(cl) = content_length {
        let e = head_end.checked_add(cl as usize).ok_or(ParseErr::Malformed)?;
        if e > p.len() {
            return Err(ParseErr::Incomplete);
        }
        e
    } else {
        head_end
    };

    Ok(ParsedHttp {
        method,
        uri,
        version,
        code,
        phrase,
        headers,
        head_end,
        end,
        content_length,
    })
}

fn emit_request(ev: &mut StreamEvent, msg: &ParsedHttp) {
    ev.field(
        "http.request.method",
        "Request Method",
        FieldValue::Str(msg.method.clone()),
        msg.method.clone(),
    );
    ev.field(
        "http.request.uri",
        "Request URI",
        FieldValue::Str(msg.uri.clone()),
        msg.uri.clone(),
    );
    ev.field(
        "http.request.version",
        "Request Version",
        FieldValue::Str(msg.version.clone()),
        msg.version.clone(),
    );
    if let Some(v) = header_value(&msg.headers, "host") {
        ev.field("http.host", "Host", FieldValue::Str(v.to_string()), v.to_string());
    }
    if let Some(v) = header_value(&msg.headers, "user-agent") {
        ev.field(
            "http.user_agent",
            "User-Agent",
            FieldValue::Str(v.to_string()),
            v.to_string(),
        );
    }
    if let Some(cl) = msg.content_length {
        ev.field(
            "http.content_length",
            "Content-Length",
            FieldValue::U64(cl),
            cl.to_string(),
        );
    }
    if let Some(v) = header_value(&msg.headers, "authorization") {
        ev.field(
            "http.authorization",
            "Authorization",
            FieldValue::Str(v.to_string()),
            v.to_string(),
        );
    }
    if let Some(v) = header_value(&msg.headers, "content-type") {
        ev.field(
            "http.content_type",
            "Content-Type",
            FieldValue::Str(v.to_string()),
            v.to_string(),
        );
    }
    if let Some(v) = header_value(&msg.headers, "upgrade") {
        ev.field(
            "http.upgrade",
            "Upgrade",
            FieldValue::Str(v.to_string()),
            v.to_string(),
        );
    }
    ev.set_info(format!("{} {} {}", msg.method, msg.uri, msg.version));
}

fn emit_response(ev: &mut StreamEvent, msg: &ParsedHttp) {
    ev.field(
        "http.response.code",
        "Status Code",
        FieldValue::U64(msg.code),
        msg.code.to_string(),
    );
    ev.field(
        "http.response.phrase",
        "Response Phrase",
        FieldValue::Str(msg.phrase.clone()),
        msg.phrase.clone(),
    );
    if let Some(v) = header_value(&msg.headers, "host") {
        ev.field("http.host", "Host", FieldValue::Str(v.to_string()), v.to_string());
    }
    if let Some(v) = header_value(&msg.headers, "server") {
        ev.field("http.server", "Server", FieldValue::Str(v.to_string()), v.to_string());
    }
    let mut content_type: Option<String> = None;
    if let Some(v) = header_value(&msg.headers, "content-type") {
        content_type = Some(v.to_string());
        ev.field(
            "http.content_type",
            "Content-Type",
            FieldValue::Str(v.to_string()),
            v.to_string(),
        );
    }
    if let Some(cl) = msg.content_length {
        ev.field(
            "http.content_length",
            "Content-Length",
            FieldValue::U64(cl),
            cl.to_string(),
        );
    }
    if let Some(v) = header_value(&msg.headers, "authorization") {
        ev.field(
            "http.authorization",
            "Authorization",
            FieldValue::Str(v.to_string()),
            v.to_string(),
        );
    }
    if let Some(v) = header_value(&msg.headers, "user-agent") {
        ev.field(
            "http.user_agent",
            "User-Agent",
            FieldValue::Str(v.to_string()),
            v.to_string(),
        );
    }
    if let Some(v) = header_value(&msg.headers, "upgrade") {
        ev.field(
            "http.upgrade",
            "Upgrade",
            FieldValue::Str(v.to_string()),
            v.to_string(),
        );
    }
    let mut info = format!("{} {} {}", msg.version, msg.code, msg.phrase);
    info = info.trim_end().to_string();
    if let Some(ct) = content_type {
        info.push_str(&format!("  ({})", ct));
    }
    ev.set_info(info);
}

fn emit_http_malformed(stream: &ByteStream, pos: usize, out: &mut Vec<StreamEvent>, what: &str) {
    let line_end = stream.bytes[pos.min(stream.len())..]
        .iter()
        .position(|&c| c == b'\n')
        .map(|i| pos + i + 1)
        .unwrap_or(stream.len());
    let off = line_end.max(pos + 1).min(stream.len());
    let Some(frame) = stream.completing_frame(off) else {
        return;
    };
    let mut ev = StreamEvent::new(frame, "http", "HTTP");
    ev.expert(Severity::Note, "Malformed", what);
    out.push(ev);
}

fn is_websocket_upgrade(msg: &ParsedHttp) -> bool {
    header_value(&msg.headers, "upgrade")
        .map(|v| v.to_ascii_lowercase().contains("websocket"))
        .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
fn parse_requests_range(
    stream: &ByteStream,
    start_pos: usize,
    out: &mut Vec<StreamEvent>,
    req_count: &mut usize,
    upgrades: &mut Vec<(usize, usize)>,
    stop_at_upgrade: bool,
) -> (usize, bool) {
    let mut pos = start_pos;
    while pos < stream.len() {
        match parse_http_message(&stream.bytes, pos, false) {
            Ok(msg) => {
                let Some(frame) = stream.completing_frame(msg.end) else {
                    return (pos, false);
                };
                let mut ev = StreamEvent::new(frame, "http", "HTTP");
                emit_request(&mut ev, &msg);
                out.push(ev);
                let upgrade = is_websocket_upgrade(&msg);
                if upgrade {
                    upgrades.push((*req_count, msg.end));
                }
                *req_count += 1;
                let next = msg.end;
                if next <= pos {
                    return (pos, false);
                }
                pos = next;
                if upgrade && stop_at_upgrade {
                    return (pos, true);
                }
            }
            Err(ParseErr::Incomplete) => return (pos, false),
            Err(ParseErr::Malformed) => {
                emit_http_malformed(stream, pos, out, "Malformed HTTP request");
                return (pos, false);
            }
        }
    }
    (pos, false)
}

/// Stream-level HTTP/1.x dissection (request/response pairing over reassembled
/// streams). Appends `http` events to `out` and reports WebSocket upgrades.
pub fn dissect_stream(
    c2s: &ByteStream,
    s2c: &ByteStream,
    out: &mut Vec<StreamEvent>,
) -> HttpStreamOutcome {
    let mut outcome = HttpStreamOutcome::default();

    // Phase 1: requests, pausing after a WebSocket upgrade request so we don't
    // misparse subsequent WebSocket framing as HTTP.
    let mut req_count = 0usize;
    let mut upgrades: Vec<(usize, usize)> = Vec::new();
    let (pause_pos, paused) =
        parse_requests_range(c2s, 0, out, &mut req_count, &mut upgrades, true);

    // Phase 2: responses, paired with requests by index.
    let mut resp_idx = 0usize;
    let mut rpos = 0usize;
    let mut upgrade: Option<WebSocketUpgrade> = None;
    while rpos < s2c.len() {
        match parse_http_message(&s2c.bytes, rpos, true) {
            Ok(msg) => {
                let Some(frame) = s2c.completing_frame(msg.end) else {
                    break;
                };
                let mut ev = StreamEvent::new(frame, "http", "HTTP");
                emit_response(&mut ev, &msg);
                out.push(ev);
                if msg.code == 101 {
                    if let Some(&(_, req_end)) = upgrades.iter().find(|(i, _)| *i == resp_idx) {
                        upgrade = Some(WebSocketUpgrade {
                            c2s_offset: req_end,
                            s2c_offset: msg.head_end,
                        });
                        break;
                    }
                }
                resp_idx += 1;
                let next = msg.end;
                if next <= rpos {
                    break;
                }
                rpos = next;
            }
            Err(ParseErr::Incomplete) => break,
            Err(ParseErr::Malformed) => {
                emit_http_malformed(s2c, rpos, out, "Malformed HTTP response");
                break;
            }
        }
    }

    if let Some(up) = upgrade {
        outcome.websocket = Some(up);
        return outcome;
    }

    // Phase 3: if we paused at an upgrade request that was not accepted,
    // continue parsing any remaining requests.
    if paused && pause_pos < c2s.len() {
        let _ = parse_requests_range(c2s, pause_pos, out, &mut req_count, &mut upgrades, false);
    }
    outcome
}
