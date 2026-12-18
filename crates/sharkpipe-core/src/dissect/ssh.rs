use super::{data, Ctx, PacketBuilder};
use crate::types::FieldValue;

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end || !frame[off..].starts_with(b"SSH-") {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let p = &frame[off..end];

    // Banner line: up to CRLF, LF, or end of payload; strip trailing CR.
    let line_end = p
        .iter()
        .position(|&c| c == b'\n')
        .map(|i| {
            let mut e = i;
            if e > 0 && p[e - 1] == b'\r' {
                e -= 1;
            }
            e
        })
        .unwrap_or_else(|| {
            let mut e = p.len();
            if e > 0 && p[e - 1] == b'\r' {
                e -= 1;
            }
            e
        });
    let banner = String::from_utf8_lossy(&p[..line_end]).into_owned();

    b.layer("ssh", "SSH Protocol", off, end);

    let rest = banner.strip_prefix("SSH-").unwrap_or(&banner);
    let (version, software) = match rest.find('-') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, ""),
    };

    b.field(
        "ssh.protocol",
        "Protocol",
        FieldValue::Str(banner.clone()),
        banner.clone(),
    );
    b.field(
        "ssh.version",
        "Version",
        FieldValue::Str(version.to_string()),
        version.to_string(),
    );
    b.field(
        "ssh.software",
        "Software",
        FieldValue::Str(software.to_string()),
        software.to_string(),
    );
    b.set_info(format!("SSH Protocol: {}", banner));
}

// ---------- stream-level dissection (v0.2 M9b) ----------

/// SSH banner (first line of each direction) over reassembled streams.
pub fn dissect_stream(
    c2s: &crate::stream::ByteStream,
    s2c: &crate::stream::ByteStream,
    out: &mut Vec<crate::stream::StreamEvent>,
) {
    dissect_dir(c2s, out);
    dissect_dir(s2c, out);
}

fn dissect_dir(stream: &crate::stream::ByteStream, out: &mut Vec<crate::stream::StreamEvent>) {
    let p = &stream.bytes;
    if p.is_empty() {
        return;
    }
    let (line_end, end) = match p.iter().position(|&c| c == b'\n') {
        Some(nl) => {
            let mut le = nl;
            if le > 0 && p[le - 1] == b'\r' {
                le -= 1;
            }
            (le, nl + 1)
        }
        None => {
            let mut le = p.len();
            if le > 0 && p[le - 1] == b'\r' {
                le -= 1;
            }
            (le, p.len())
        }
    };
    let banner = String::from_utf8_lossy(&p[..line_end]).into_owned();
    if !banner.starts_with("SSH-") {
        return;
    }
    let Some(frame) = stream.completing_frame(end) else {
        return;
    };
    let rest = banner.strip_prefix("SSH-").unwrap_or(&banner);
    let (version, software) = match rest.find('-') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, ""),
    };
    let mut ev = crate::stream::StreamEvent::new(frame, "ssh", "SSH Protocol");
    ev.field(
        "ssh.protocol",
        "Protocol",
        FieldValue::Str(banner.clone()),
        banner.clone(),
    );
    ev.field(
        "ssh.version",
        "Version",
        FieldValue::Str(version.to_string()),
        version.to_string(),
    );
    ev.field(
        "ssh.software",
        "Software",
        FieldValue::Str(software.to_string()),
        software.to_string(),
    );
    ev.set_info(format!("SSH Protocol: {}", banner));
    out.push(ev);
}
