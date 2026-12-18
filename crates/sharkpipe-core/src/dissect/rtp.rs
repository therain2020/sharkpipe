//! RTP (RFC 3550) dissection with a conservative UDP heuristic.
//!
//! `looks_like` requires version 2, a full 12-byte fixed header, RTP-style
//! session ports (even, >= 1024) and rejects payloads claimed by DNS, QUIC
//! long headers, DTLS, WireGuard or common text protocols (HTTP/TLS/SIP).

use super::{data, dns, dtls, quic, wireguard, Ctx, PacketBuilder};
use crate::bytes::{be_u16, be_u32};
use crate::types::FieldValue;

const HDR_LEN: usize = 12;

fn session_port(p: u16) -> bool {
    p >= 1024 && p % 2 == 0
}

fn looks_like_text(p: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
        b"HTTP/1.",
        b"HTTP/2",
        b"SIP/2.0",
        b"INVITE ",
        b"REGISTER ",
        b"ACK ",
        b"BYE ",
        b"CANCEL ",
        b"USER ",
        b"220 ",
    ];
    if PREFIXES.iter().any(|m| p.starts_with(m)) {
        return true;
    }
    // TLS record layer (ContentType 20..=23, version 3.x).
    p.len() >= 3 && matches!(p[0], 0x14..=0x17) && p[1] == 0x03 && p[2] <= 0x04
}

pub fn looks_like(srcport: u16, dstport: u16, payload: &[u8]) -> bool {
    if payload.len() < HDR_LEN {
        return false;
    }
    // Version bits must be 2.
    if payload[0] >> 6 != 2 {
        return false;
    }
    // Reject payloads owned by other heuristics or common text protocols.
    if dtls::looks_like(payload)
        || quic::looks_like(payload)
        || wireguard::looks_like(payload)
        || looks_like_text(payload)
    {
        return false;
    }
    // Reject payloads that parse cleanly as DNS.
    if !dns::parse_message(payload).malformed {
        return false;
    }
    let p_type = payload[1] & 0x7f;
    let src_ok = session_port(srcport);
    let dst_ok = session_port(dstport);
    (src_ok && dst_ok) || ((src_ok || dst_ok) && (96..=127).contains(&p_type))
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end || end - off < HDR_LEN {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let p = &frame[off..end];
    let version = p[0] >> 6;
    if version != 2 {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let _padding = (p[0] >> 5) & 1;
    let _extension = (p[0] >> 4) & 1;
    let _csrc_count = p[0] & 0x0f;
    let marker = (p[1] >> 7) & 1 == 1;
    let p_type = (p[1] & 0x7f) as u64;
    let seq = be_u16(&p[2..4]).unwrap_or(0) as u64;
    let timestamp = be_u32(&p[4..8]).unwrap_or(0) as u64;
    let ssrc = be_u32(&p[8..12]).unwrap_or(0) as u64;

    b.layer("rtp", "Real-Time Transport Protocol", off, end);
    b.field(
        "rtp.version",
        "Version",
        FieldValue::U64(version as u64),
        version.to_string(),
    );
    b.field(
        "rtp.marker",
        "Marker",
        FieldValue::Bool(marker),
        if marker { "True" } else { "False" },
    );
    b.field(
        "rtp.p_type",
        "Payload Type",
        FieldValue::U64(p_type),
        p_type.to_string(),
    );
    b.field(
        "rtp.seq",
        "Sequence Number",
        FieldValue::U64(seq),
        seq.to_string(),
    );
    b.field(
        "rtp.timestamp",
        "Timestamp",
        FieldValue::U64(timestamp),
        timestamp.to_string(),
    );
    b.field(
        "rtp.ssrc",
        "Synchronization Source",
        FieldValue::U64(ssrc),
        format!("0x{:08x}", ssrc),
    );
    b.set_info(format!(
        "PT={} SSRC=0x{:08x} Seq={} Time={}",
        p_type, ssrc, seq, timestamp
    ));
}
