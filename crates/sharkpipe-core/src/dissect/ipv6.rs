//! IPv6 dissection (base header; extension headers are flagged, not parsed in v1).

use super::{data, icmp, tcp, udp, Ctx, PacketBuilder};
use crate::bytes::ipv6_str;
use crate::flow::IpAddrKey;
use crate::types::{FieldValue, Severity};

const IPV6_HDR_LEN: usize = 40;

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let n = frame.len();
    if off >= n {
        return;
    }
    if off + IPV6_HDR_LEN > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "IPv6 header truncated: need 40 bytes at offset {}, have {}",
                off,
                n - off
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    let b0 = frame[off];
    let b1 = frame[off + 1];
    let b2 = frame[off + 2];
    let b3 = frame[off + 3];
    let version = b0 >> 4;
    if version != 6 {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!("IPv6 header has invalid version {} (expected 6)", version),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }
    let tclass = (((b0 & 0x0f) as u64) << 4) | ((b1 >> 4) as u64);
    let flow = (((b1 & 0x0f) as u64) << 16) | ((b2 as u64) << 8) | b3 as u64;
    let plen = u16::from_be_bytes([frame[off + 4], frame[off + 5]]);
    let nxt = frame[off + 6];
    let hlim = frame[off + 7];
    let mut src = [0u8; 16];
    src.copy_from_slice(&frame[off + 8..off + 24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&frame[off + 24..off + 40]);
    let src_s = ipv6_str(&src);
    let dst_s = ipv6_str(&dst);

    b.layer("ipv6", "Internet Protocol Version 6", off, off + IPV6_HDR_LEN);
    b.field(
        "ipv6.version",
        "Version",
        FieldValue::U64(version as u64),
        version.to_string(),
    );
    b.field(
        "ipv6.tclass",
        "Traffic Class",
        FieldValue::U64(tclass),
        tclass.to_string(),
    );
    b.field("ipv6.flow", "Flow Label", FieldValue::U64(flow), flow.to_string());
    b.field(
        "ipv6.plen",
        "Payload Length",
        FieldValue::U64(plen as u64),
        plen.to_string(),
    );
    b.field("ipv6.nxt", "Next Header", FieldValue::U64(nxt as u64), nxt.to_string());
    b.field(
        "ipv6.hlim",
        "Hop Limit",
        FieldValue::U64(hlim as u64),
        hlim.to_string(),
    );
    b.field("ipv6.src", "Source Address", FieldValue::Str(src_s.clone()), src_s.clone());
    b.field("ipv6.dst", "Destination Address", FieldValue::Str(dst_s.clone()), dst_s.clone());
    b.field("ipv6.addr", "Source Address", FieldValue::Str(src_s.clone()), src_s);
    b.field("ipv6.addr", "Destination Address", FieldValue::Str(dst_s.clone()), dst_s);

    let transport_off = off + IPV6_HDR_LEN;
    // The payload ends after plen bytes; trailing bytes (Ethernet padding) are left for the
    // top-level safety net. plen == 0 means no payload (jumbograms unsupported).
    let plen_usize = plen as usize;
    let end = if plen_usize == 0 {
        transport_off
    } else if transport_off + plen_usize <= n {
        transport_off + plen_usize
    } else {
        n
    };
    let sub = &frame[..end];

    match nxt {
        6 => tcp::dissect(
            ctx,
            sub,
            transport_off,
            b,
            IpAddrKey::V6(src),
            IpAddrKey::V6(dst),
        ),
        17 => udp::dissect(
            ctx,
            sub,
            transport_off,
            b,
            IpAddrKey::V6(src),
            IpAddrKey::V6(dst),
        ),
        58 => icmp::dissect_v6(ctx, sub, transport_off, b),
        // 0 = Hop-by-Hop, 43 = Routing, 44 = Fragment, 60 = Destination Options.
        0 | 43 | 44 | 60 => {
            b.expert(
                Severity::Note,
                "Protocol",
                "IPv6 extension header not dissected in v1",
            );
            data::dissect(ctx, sub, transport_off, b);
        }
        _ => data::dissect(ctx, sub, transport_off, b),
    }
    b.set_info_if_empty("IPv6");
}
