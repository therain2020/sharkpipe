//! ICMP (IPv4) and ICMPv6 dissection.

use super::{data, Ctx, PacketBuilder};
use crate::bytes::be_u16;
use crate::types::{FieldValue, Severity};

const ICMP_MIN_HDR_LEN: usize = 8;

/// ICMPv4 (`dissect`) — the icmp layer owns the remaining bytes of the frame.
pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let n = frame.len();
    if off >= n {
        return;
    }
    if off + ICMP_MIN_HDR_LEN > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "ICMP header truncated: need 8 bytes at offset {}, have {}",
                off,
                n - off
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    let icmp_type = frame[off];
    let code = frame[off + 1];
    let checksum = be_u16(&frame[off + 2..off + 4]).unwrap_or(0);
    let ck_disp = format!("0x{:04x}", checksum);

    b.layer("icmp", "Internet Control Message Protocol", off, n);
    b.field(
        "icmp.type",
        "Type",
        FieldValue::U64(icmp_type as u64),
        icmp_type.to_string(),
    );
    b.field(
        "icmp.code",
        "Code",
        FieldValue::U64(code as u64),
        code.to_string(),
    );
    b.field(
        "icmp.checksum",
        "Checksum",
        FieldValue::Str(ck_disp.clone()),
        ck_disp,
    );

    let info = match icmp_type {
        0 | 8 => {
            let ident = be_u16(&frame[off + 4..off + 6]).unwrap_or(0);
            let seq = be_u16(&frame[off + 6..off + 8]).unwrap_or(0);
            // Wireshark prints seq as "be/le" (big-endian / byte-swapped).
            let seq_le = seq.swap_bytes();
            b.field(
                "icmp.ident",
                "Identifier (BE)",
                FieldValue::U64(ident as u64),
                format!("0x{:04x}", ident),
            );
            b.field(
                "icmp.seq",
                "Sequence number (BE)",
                FieldValue::U64(seq as u64),
                seq.to_string(),
            );
            let what = if icmp_type == 8 { "request" } else { "reply" };
            format!(
                "Echo (ping) {}  id=0x{:04x}, seq={}/{}",
                what, ident, seq, seq_le
            )
        }
        3 => format!("Destination unreachable (code {})", code),
        _ => format!("Type={} Code={}", icmp_type, code),
    };
    b.set_info(info);
}

/// ICMPv6 — the icmpv6 layer owns the remaining bytes of the frame.
pub fn dissect_v6(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let n = frame.len();
    if off >= n {
        return;
    }
    if off + ICMP_MIN_HDR_LEN > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "ICMPv6 header truncated: need 8 bytes at offset {}, have {}",
                off,
                n - off
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    let icmp_type = frame[off];
    let code = frame[off + 1];
    let checksum = be_u16(&frame[off + 2..off + 4]).unwrap_or(0);
    let ck_disp = format!("0x{:04x}", checksum);

    b.layer("icmpv6", "Internet Control Message Protocol v6", off, n);
    b.field(
        "icmpv6.type",
        "Type",
        FieldValue::U64(icmp_type as u64),
        icmp_type.to_string(),
    );
    b.field(
        "icmpv6.code",
        "Code",
        FieldValue::U64(code as u64),
        code.to_string(),
    );
    b.field(
        "icmpv6.checksum",
        "Checksum",
        FieldValue::Str(ck_disp.clone()),
        ck_disp,
    );

    let info = match icmp_type {
        128 => "Echo (ping) request".to_string(),
        129 => "Echo (ping) reply".to_string(),
        135 => "Neighbor Solicitation".to_string(),
        136 => "Neighbor Advertisement".to_string(),
        1 => format!("Destination unreachable (code {})", code),
        3 => format!("Time exceeded (code {})", code),
        _ => format!("Type={} Code={}", icmp_type, code),
    };
    b.set_info(info);
}
