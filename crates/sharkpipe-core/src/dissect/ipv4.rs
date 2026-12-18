//! IPv4 dissection.

use super::{data, icmp, tcp, udp, Ctx, PacketBuilder};
use crate::bytes::{internet_checksum, ipv4_str};
use crate::flow::IpAddrKey;
use crate::types::{FieldValue, Severity};

const IPV4_MIN_HDR_LEN: usize = 20;

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let n = frame.len();
    if off >= n {
        return;
    }
    if off + IPV4_MIN_HDR_LEN > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "IPv4 header truncated: need 20 bytes at offset {}, have {}",
                off,
                n - off
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    let ver_ihl = frame[off];
    let version = ver_ihl >> 4;
    let ihl = (ver_ihl & 0x0f) as usize;
    if version != 4 {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!("IPv4 header has invalid version {} (expected 4)", version),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }
    let hdr_len = ihl * 4;
    if ihl < 5 || off + hdr_len > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "IPv4 header length invalid or truncated: ihl={} ({} bytes), {} available",
                ihl,
                hdr_len,
                n - off
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    let total_len = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
    let id = u16::from_be_bytes([frame[off + 4], frame[off + 5]]);
    let flags_frag = u16::from_be_bytes([frame[off + 6], frame[off + 7]]);
    let df = (flags_frag & 0x4000) != 0;
    let mf = (flags_frag & 0x2000) != 0;
    // Wireshark reports fragment offsets in bytes (raw 13-bit value * 8).
    let frag_offset = ((flags_frag & 0x1fff) as u64) * 8;
    let ttl = frame[off + 8];
    let proto = frame[off + 9];
    let checksum = u16::from_be_bytes([frame[off + 10], frame[off + 11]]);
    let src: [u8; 4] = [
        frame[off + 12],
        frame[off + 13],
        frame[off + 14],
        frame[off + 15],
    ];
    let dst: [u8; 4] = [
        frame[off + 16],
        frame[off + 17],
        frame[off + 18],
        frame[off + 19],
    ];
    let src_s = ipv4_str(&src);
    let dst_s = ipv4_str(&dst);

    // A correct header checksum computes to zero over the whole header (including the field).
    let ck_ok = internet_checksum(&frame[off..off + hdr_len]) == 0;
    let ck_status: u64 = if ck_ok { 1 } else { 0 };
    let ck_disp = format!("0x{:04x}", checksum);

    b.layer("ip", "Internet Protocol Version 4", off, off + hdr_len);
    b.field(
        "ip.version",
        "Version",
        FieldValue::U64(version as u64),
        version.to_string(),
    );
    b.field(
        "ip.hdr_len",
        "Header Length",
        FieldValue::U64(hdr_len as u64),
        hdr_len.to_string(),
    );
    b.field(
        "ip.len",
        "Total Length",
        FieldValue::U64(total_len as u64),
        total_len.to_string(),
    );
    b.field("ip.id", "Identification", FieldValue::U64(id as u64), id.to_string());
    b.field(
        "ip.flags.df",
        "Don't fragment",
        FieldValue::Bool(df),
        if df { "1" } else { "0" },
    );
    b.field(
        "ip.flags.mf",
        "More fragments",
        FieldValue::Bool(mf),
        if mf { "1" } else { "0" },
    );
    b.field(
        "ip.frag_offset",
        "Fragment offset",
        FieldValue::U64(frag_offset),
        frag_offset.to_string(),
    );
    b.field("ip.ttl", "Time to live", FieldValue::U64(ttl as u64), ttl.to_string());
    b.field(
        "ip.proto",
        "Protocol",
        FieldValue::U64(proto as u64),
        proto.to_string(),
    );
    b.field(
        "ip.checksum",
        "Header checksum",
        FieldValue::Str(ck_disp.clone()),
        ck_disp,
    );
    b.field(
        "ip.checksum.status",
        "Header checksum status",
        FieldValue::U64(ck_status),
        if ck_ok { "Good" } else { "Bad" },
    );
    b.field("ip.src", "Source Address", FieldValue::Str(src_s.clone()), src_s.clone());
    b.field("ip.dst", "Destination Address", FieldValue::Str(dst_s.clone()), dst_s.clone());
    b.field("ip.addr", "Source Address", FieldValue::Str(src_s.clone()), src_s);
    b.field("ip.addr", "Destination Address", FieldValue::Str(dst_s.clone()), dst_s);

    if !ck_ok {
        b.expert(Severity::Warn, "Checksum", "Bad IP checksum");
    }

    let transport_off = off + hdr_len;
    // IP payload ends at total_len; anything after that (Ethernet padding) is left for the
    // top-level safety net to account for as data. total_len == 0 (offload) or shorter-than-
    // header values fall back to "everything remaining".
    let total = total_len as usize;
    let end = if total >= hdr_len && off + total <= n {
        off + total
    } else {
        n
    };
    let sub = &frame[..end];

    // Fragmented packets are not reassembled in v1: show the header, leave payload as data.
    if mf || frag_offset > 0 {
        b.expert(
            Severity::Note,
            "Protocol",
            "Fragmented IPv4 packet — payload not reassembled",
        );
        data::dissect(ctx, sub, transport_off, b);
        b.set_info_if_empty("IPv4 (fragmented)");
        return;
    }

    match proto {
        6 => tcp::dissect(
            ctx,
            sub,
            transport_off,
            b,
            IpAddrKey::V4(src),
            IpAddrKey::V4(dst),
        ),
        17 => udp::dissect(
            ctx,
            sub,
            transport_off,
            b,
            IpAddrKey::V4(src),
            IpAddrKey::V4(dst),
        ),
        1 => icmp::dissect(ctx, sub, transport_off, b),
        _ => data::dissect(ctx, sub, transport_off, b),
    }
    b.set_info_if_empty("IPv4");
}
