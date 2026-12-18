use super::{data, Ctx, PacketBuilder};
use crate::bytes::{be_u16, ipv4_str};
use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};
use std::net::Ipv6Addr;

const MAX_POINTER_JUMPS: u32 = 32;
const MAX_QUESTIONS: usize = 64;
const MAX_ANSWERS: usize = 256;

/// Decode a DNS name starting at `start` within `msg`.
/// Returns (name, offset just past the name in the original stream).
/// Handles RFC 1035 label sequences and compression pointers, with loop protection.
fn parse_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut next_pos: Option<usize> = None;
    let mut jumps: u32 = 0;
    let mut total_len: usize = 0;
    loop {
        let b = *msg.get(pos)?;
        if b & 0xC0 == 0xC0 {
            let b2 = *msg.get(pos.checked_add(1)?)?;
            let ptr = (((b & 0x3f) as usize) << 8) | (b2 as usize);
            if next_pos.is_none() {
                next_pos = Some(pos + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return None;
            }
            pos = ptr;
        } else if b & 0xC0 != 0 {
            // Reserved label type (0x40 / 0x80).
            return None;
        } else if b == 0 {
            let end = next_pos.unwrap_or(pos + 1);
            let name = if labels.is_empty() {
                ".".to_string()
            } else {
                labels.join(".")
            };
            return Some((name, end));
        } else {
            let len = b as usize;
            if len > 63 {
                return None;
            }
            let s = pos.checked_add(1)?;
            let e = s.checked_add(len)?;
            let bytes = msg.get(s..e)?;
            total_len += len + 1;
            if total_len > 255 {
                return None;
            }
            labels.push(String::from_utf8_lossy(bytes).into_owned());
            pos = e;
        }
    }
}

fn type_name(t: u16) -> String {
    match t {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        6 => "SOA".to_string(),
        12 => "PTR".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        33 => "SRV".to_string(),
        41 => "OPT".to_string(),
        255 => "ANY".to_string(),
        other => format!("type {}", other),
    }
}

fn rcode_name(rcode: u16) -> &'static str {
    match rcode {
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "ERROR",
    }
}

/// A single parsed DNS field, independent of the packet/stream representation.
#[derive(Debug, Clone)]
pub struct DnsField {
    pub name: &'static str,
    pub label: &'static str,
    pub value: FieldValue,
    pub display: String,
}

/// Result of parsing one DNS message (wire format, no TCP length prefix).
#[derive(Debug, Clone, Default)]
pub struct ParsedDns {
    pub fields: Vec<DnsField>,
    pub info: String,
    pub malformed: bool,
}

impl ParsedDns {
    fn field(
        &mut self,
        name: &'static str,
        label: &'static str,
        value: FieldValue,
        display: impl Into<String>,
    ) {
        self.fields.push(DnsField {
            name,
            label,
            value,
            display: display.into(),
        });
    }
}

/// Parse a DNS message (without any transport framing). Shared by the
/// per-frame UDP dissector and the DNS-over-TCP stream dissector.
pub fn parse_message(msg: &[u8]) -> ParsedDns {
    let mut out = ParsedDns::default();
    if msg.len() < 12 {
        out.info = "DNS".to_string();
        out.malformed = true;
        return out;
    }

    let id = be_u16(&msg[0..2]).unwrap_or(0);
    let flags = be_u16(&msg[2..4]).unwrap_or(0);
    let qdcount = be_u16(&msg[4..6]).unwrap_or(0) as usize;
    let ancount = be_u16(&msg[6..8]).unwrap_or(0) as usize;
    let nscount = be_u16(&msg[8..10]).unwrap_or(0);
    let arcount = be_u16(&msg[10..12]).unwrap_or(0);

    let qr = (flags >> 15) & 1;
    let opcode = (flags >> 11) & 0xf;
    let rcode = flags & 0xf;

    out.field(
        "dns.id",
        "Transaction ID",
        FieldValue::U64(id as u64),
        format!("0x{:04x}", id),
    );
    out.field(
        "dns.flags.response",
        "Response",
        FieldValue::Bool(qr == 1),
        if qr == 1 { "True" } else { "False" },
    );
    out.field(
        "dns.flags.opcode",
        "Opcode",
        FieldValue::U64(opcode as u64),
        opcode.to_string(),
    );
    out.field(
        "dns.flags.rcode",
        "Response code",
        FieldValue::U64(rcode as u64),
        rcode.to_string(),
    );
    out.field(
        "dns.count.queries",
        "Queries",
        FieldValue::U64(qdcount as u64),
        qdcount.to_string(),
    );
    out.field(
        "dns.count.answers",
        "Answers",
        FieldValue::U64(ancount as u64),
        ancount.to_string(),
    );
    let _ = (nscount, arcount);

    let mut malformed = false;
    let mut pos: usize = 12;
    let mut q_summary: Vec<String> = Vec::new();

    // Questions
    for _ in 0..qdcount.min(MAX_QUESTIONS) {
        let name = match parse_name(msg, pos) {
            Some((n, next)) => {
                pos = next;
                n
            }
            None => {
                malformed = true;
                break;
            }
        };
        let qtype = match be_u16(msg.get(pos..pos + 2).unwrap_or(&[])) {
            Some(v) => v,
            None => {
                malformed = true;
                break;
            }
        };
        let qclass = match be_u16(
            msg.get(pos.checked_add(2).unwrap_or(0)..pos.checked_add(4).unwrap_or(0))
                .unwrap_or(&[]),
        ) {
            Some(v) => v,
            None => {
                malformed = true;
                break;
            }
        };
        pos = match pos.checked_add(4) {
            Some(p) if p <= msg.len() => p,
            _ => {
                malformed = true;
                break;
            }
        };
        out.field(
            "dns.qry.name",
            "Name",
            FieldValue::Str(name.clone()),
            name.clone(),
        );
        out.field(
            "dns.qry.type",
            "Type",
            FieldValue::U64(qtype as u64),
            type_name(qtype),
        );
        out.field(
            "dns.qry.class",
            "Class",
            FieldValue::U64(qclass as u64),
            format!("0x{:04x}", qclass),
        );
        q_summary.push(format!("{} {}", type_name(qtype), name));
    }

    // Answers
    let mut a_summary: Vec<String> = Vec::new();
    if !malformed {
        for _ in 0..ancount.min(MAX_ANSWERS) {
            // name (decoded/skipped)
            match parse_name(msg, pos) {
                Some((_, next)) => pos = next,
                None => {
                    malformed = true;
                    break;
                }
            }
            if pos + 10 > msg.len() {
                malformed = true;
                break;
            }
            let rtype = be_u16(&msg[pos..pos + 2]).unwrap_or(0);
            // class at pos+2..pos+4
            // ttl at pos+4..pos+8
            let rdlength = be_u16(&msg[pos + 8..pos + 10]).unwrap_or(0) as usize;
            let rdata_off = pos + 10;
            let rdata_end = match rdata_off.checked_add(rdlength) {
                Some(e) if e <= msg.len() => e,
                _ => {
                    malformed = true;
                    break;
                }
            };
            let rdata = &msg[rdata_off..rdata_end];
            match rtype {
                1 => {
                    if rdata.len() == 4 {
                        let s = ipv4_str(rdata);
                        out.field("dns.a", "Address", FieldValue::Str(s.clone()), s.clone());
                        a_summary.push(format!("A {}", s));
                    }
                }
                28 => {
                    if rdata.len() == 16 {
                        let mut arr = [0u8; 16];
                        arr.copy_from_slice(rdata);
                        let s = Ipv6Addr::from(arr).to_string();
                        out.field(
                            "dns.aaaa",
                            "Address",
                            FieldValue::Str(s.clone()),
                            s.clone(),
                        );
                        a_summary.push(format!("AAAA {}", s));
                    }
                }
                5 => {
                    if let Some((name, _)) = parse_name(msg, rdata_off) {
                        out.field(
                            "dns.cname",
                            "CNAME",
                            FieldValue::Str(name.clone()),
                            name.clone(),
                        );
                        a_summary.push(format!("CNAME {}", name));
                    } else {
                        malformed = true;
                        break;
                    }
                }
                12 => {
                    if let Some((name, _)) = parse_name(msg, rdata_off) {
                        out.field(
                            "dns.ptr.domain_name",
                            "PTR",
                            FieldValue::Str(name.clone()),
                            name.clone(),
                        );
                        a_summary.push(format!("PTR {}", name));
                    } else {
                        malformed = true;
                        break;
                    }
                }
                _ => {}
            }
            pos = rdata_end;
        }
    }

    // Info string
    let op_str = match opcode {
        0 => "Standard query",
        1 => "IQuery",
        2 => "Status",
        4 => "Notify",
        5 => "Dynamic update",
        _ => "Query",
    };
    let mut info = if qr == 1 {
        format!("{} response 0x{:04x}", op_str, id)
    } else {
        format!("{} 0x{:04x}", op_str, id)
    };
    if !q_summary.is_empty() {
        info.push(' ');
        info.push_str(&q_summary.join(", "));
    }
    if qr == 1 {
        for a in &a_summary {
            info.push(' ');
            info.push_str(a);
        }
    }
    if rcode != 0 {
        info.push(' ');
        info.push_str(rcode_name(rcode));
    }

    out.info = info;
    out.malformed = malformed;
    out
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end || end - off < 12 {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let msg = &frame[off..end];

    b.layer("dns", "Domain Name System", off, end);
    let parsed = parse_message(msg);
    for f in parsed.fields {
        b.field(f.name, f.label, f.value, f.display);
    }
    if parsed.malformed {
        b.expert(Severity::Note, "Malformed", "DNS message truncated/malformed");
    }
    b.set_info(parsed.info);
}

// ---------- stream-level dissection (v0.2 M9b) ----------

/// DNS over TCP: 2-byte big-endian length prefix framing over reassembled streams.
pub fn dissect_tcp_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_dir(c2s, out);
    dissect_dir(s2c, out);
}

fn emit_incomplete(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    if stream.is_empty() {
        return;
    }
    let Some(frame) = stream.completing_frame(stream.len()) else {
        return;
    };
    let mut ev = StreamEvent::new(frame, "dns", "Domain Name System");
    ev.expert(Severity::Note, "Malformed", "DNS/TCP message incomplete");
    out.push(ev);
}

fn dissect_dir(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let bytes = &stream.bytes;
    let mut pos = 0usize;
    while pos < bytes.len() {
        if pos + 2 > bytes.len() {
            emit_incomplete(stream, out);
            return;
        }
        let mlen = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        let msg_start = pos + 2;
        let msg_end = match msg_start.checked_add(mlen) {
            Some(e) => e,
            None => {
                emit_incomplete(stream, out);
                return;
            }
        };
        if msg_end > bytes.len() {
            emit_incomplete(stream, out);
            return;
        }
        if let Some(frame) = stream.completing_frame(msg_end) {
            let parsed = parse_message(&bytes[msg_start..msg_end]);
            let mut ev = StreamEvent::new(frame, "dns", "Domain Name System");
            for f in parsed.fields {
                ev.field(f.name, f.label, f.value, f.display);
            }
            if parsed.malformed {
                ev.expert(Severity::Note, "Malformed", "DNS message truncated/malformed");
            }
            ev.set_info(parsed.info);
            out.push(ev);
        }
        pos = msg_end;
    }
}
