//! IPv6 dissection: base header, extension header chain walking, fragment reassembly.

use super::frag;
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

    let mut cur_nxt = nxt;
    let mut cur_off = transport_off;
    loop {
        match cur_nxt {
            // Hop-by-Hop (0), Routing (43), Destination Options (60).
            0 | 43 | 60 => {
                if cur_off + 2 > end {
                    b.expert(
                        Severity::Error,
                        "Malformed",
                        &format!(
                            "IPv6 extension header truncated at offset {}, need 2 bytes, have {}",
                            cur_off,
                            end - cur_off
                        ),
                    );
                    data::dissect(ctx, sub, cur_off, b);
                    break;
                }
                let next_hdr = frame[cur_off];
                let ext_len = (frame[cur_off + 1] as usize + 1) * 8;
                if cur_off + ext_len > end {
                    b.expert(
                        Severity::Error,
                        "Malformed",
                        &format!(
                            "IPv6 extension header truncated: need {} bytes at offset {}, have {}",
                            ext_len,
                            cur_off,
                            end - cur_off
                        ),
                    );
                    data::dissect(ctx, sub, cur_off, b);
                    break;
                }
                b.layer("ipv6.ext", "IPv6 Extension Header", cur_off, cur_off + ext_len);
                b.field(
                    "ipv6.exthdr.type",
                    "Extension Header Type",
                    FieldValue::U64(cur_nxt as u64),
                    cur_nxt.to_string(),
                );
                b.field(
                    "ipv6.exthdr.len",
                    "Extension Header Length",
                    FieldValue::U64(ext_len as u64),
                    ext_len.to_string(),
                );
                b.field(
                    "ipv6.exthdr.nxt",
                    "Next Header",
                    FieldValue::U64(next_hdr as u64),
                    next_hdr.to_string(),
                );
                cur_off += ext_len;
                cur_nxt = next_hdr;
            }
            // Fragment header (8 bytes): next header, reserved, offset/M, identification.
            44 => {
                if cur_off + 8 > end {
                    b.expert(
                        Severity::Error,
                        "Malformed",
                        &format!(
                            "IPv6 fragment header truncated at offset {}, need 8 bytes, have {}",
                            cur_off,
                            end - cur_off
                        ),
                    );
                    data::dissect(ctx, sub, cur_off, b);
                    break;
                }
                let frag_nxt = frame[cur_off];
                let off_m = u16::from_be_bytes([frame[cur_off + 2], frame[cur_off + 3]]);
                let frag_offset = ((off_m >> 3) as u64) * 8;
                let more = (off_m & 0x0001) != 0;
                let frag_id = u32::from_be_bytes([
                    frame[cur_off + 4],
                    frame[cur_off + 5],
                    frame[cur_off + 6],
                    frame[cur_off + 7],
                ]);
                let id_disp = format!("0x{:08x}", frag_id);

                b.layer("ipv6.ext", "IPv6 Extension Header", cur_off, cur_off + 8);
                b.field(
                    "ipv6.exthdr.type",
                    "Extension Header Type",
                    FieldValue::U64(44),
                    "44".to_string(),
                );
                b.field(
                    "ipv6.exthdr.len",
                    "Extension Header Length",
                    FieldValue::U64(8),
                    "8".to_string(),
                );
                b.field(
                    "ipv6.exthdr.nxt",
                    "Next Header",
                    FieldValue::U64(frag_nxt as u64),
                    frag_nxt.to_string(),
                );
                b.field(
                    "ipv6.frag.offset",
                    "Fragment Offset",
                    FieldValue::U64(frag_offset),
                    frag_offset.to_string(),
                );
                b.field(
                    "ipv6.frag.more",
                    "More Fragments",
                    FieldValue::Bool(more),
                    if more { "1" } else { "0" },
                );
                b.field(
                    "ipv6.frag.id",
                    "Identification",
                    FieldValue::Str(id_disp.clone()),
                    id_disp,
                );

                // Atomic fragment (offset 0, M=0): not fragmented, continue the chain.
                if frag_offset == 0 && !more {
                    cur_off += 8;
                    cur_nxt = frag_nxt;
                    continue;
                }

                let payload_off = cur_off + 8;
                let payload = &sub[payload_off..];
                let note = format!(
                    "IPv6 fragment (offset {}, {} more)",
                    frag_offset,
                    if more { 1 } else { 0 }
                );
                data::dissect(ctx, sub, payload_off, b);
                b.expert(Severity::Note, "Protocol", &note);
                // Cover trailing padding now so the non-reassembled layers tile 0..n.
                if end < n {
                    data::dissect(ctx, frame, end, b);
                }

                let key = (src, dst, frag_id);
                let mut buf = ctx.state.frag_v6.remove(&key).unwrap_or_default();
                buf.insert(frag_offset as usize, payload, more, ctx.frame_number, Some(frag_nxt));
                if buf.is_complete() {
                    let assembled = buf.assemble();
                    let frames = buf.frames.clone();
                    let proto = buf.proto().unwrap_or(frag_nxt);
                    if !assembled.is_empty() {
                        frag::dissect_v6_payload(ctx, b, proto, &assembled, src, dst);
                        frag::guard_safety_net(b, n);
                    }
                    b.set_info_if_empty(note);
                    frag::note_fragments(
                        ctx,
                        &frames,
                        format!("IPv6 fragment reassembled in frame {}", ctx.frame_number),
                    );
                } else {
                    ctx.state.frag_v6.insert(key, buf);
                    b.set_info_if_empty(note);
                }
                break;
            }
            // AH: layout not decoded — Note + data for the remaining bytes.
            51 => {
                data::dissect(ctx, sub, cur_off, b);
                b.expert(Severity::Note, "Protocol", "IPv6 AH header not decoded");
                break;
            }
            // ESP: encrypted payload — Note + data.
            50 => {
                data::dissect(ctx, sub, cur_off, b);
                b.expert(Severity::Note, "Protocol", "ESP encrypted, not dissected");
                break;
            }
            // No Next Header: chain ends.
            59 => {
                if cur_off < end {
                    data::dissect(ctx, sub, cur_off, b);
                }
                break;
            }
            6 => {
                tcp::dissect(ctx, sub, cur_off, b, IpAddrKey::V6(src), IpAddrKey::V6(dst));
                break;
            }
            17 => {
                udp::dissect(ctx, sub, cur_off, b, IpAddrKey::V6(src), IpAddrKey::V6(dst));
                break;
            }
            58 => {
                icmp::dissect_v6(ctx, sub, cur_off, b);
                break;
            }
            _ => {
                data::dissect(ctx, sub, cur_off, b);
                break;
            }
        }
    }
    b.set_info_if_empty("IPv6");
}
