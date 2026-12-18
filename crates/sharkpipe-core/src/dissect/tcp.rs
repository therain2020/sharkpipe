//! TCP dissection (header, checksum verification, flow tracking, app dispatch).

use super::{data, http, ssh, tls, Ctx, PacketBuilder};
use crate::bytes::internet_checksum;
use crate::flow::{Direction, Endpoint, IpAddrKey, TcpFlags};
use crate::types::{FieldValue, Severity};

const TCP_MIN_HDR_LEN: usize = 20;

fn endpoint(ip: IpAddrKey, port: u16) -> Endpoint {
    match ip {
        IpAddrKey::V4(a) => Endpoint::v4(a, port),
        IpAddrKey::V6(a) => Endpoint::v6(a, port),
    }
}

/// Validate a TCP/UDP checksum over pseudo-header + segment (checksum field included).
/// Returns `true` when the checksum is correct.
pub(crate) fn valid_transport_checksum(
    src: IpAddrKey,
    dst: IpAddrKey,
    proto: u8,
    segment: &[u8],
) -> bool {
    let mut buf: Vec<u8> = Vec::with_capacity(segment.len() + 40);
    match (src, dst) {
        (IpAddrKey::V4(s), IpAddrKey::V4(d)) => {
            buf.extend_from_slice(&s);
            buf.extend_from_slice(&d);
            buf.push(0);
            buf.push(proto);
            buf.extend_from_slice(&((segment.len() & 0xffff) as u16).to_be_bytes());
        }
        (IpAddrKey::V6(s), IpAddrKey::V6(d)) => {
            buf.extend_from_slice(&s);
            buf.extend_from_slice(&d);
            buf.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            buf.extend_from_slice(&[0, 0, 0, proto]);
        }
        // Mismatched address families cannot be validated.
        _ => return false,
    }
    buf.extend_from_slice(segment);
    internet_checksum(&buf) == 0
}

fn looks_like_tls(p: &[u8]) -> bool {
    p.len() >= 5 && matches!(p[0], 0x14..=0x17) && p[1] == 0x03 && p[2] <= 0x04
}

fn looks_like_http(p: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    p.starts_with(b"HTTP/1.") || METHODS.iter().any(|m| p.starts_with(m))
}

fn looks_like_ssh(p: &[u8]) -> bool {
    p.starts_with(b"SSH-")
}

pub fn dissect(
    ctx: &mut Ctx,
    frame: &[u8],
    off: usize,
    b: &mut PacketBuilder,
    src_ip: IpAddrKey,
    dst_ip: IpAddrKey,
) {
    let n = frame.len();
    if off >= n {
        return;
    }
    if off + TCP_MIN_HDR_LEN > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "TCP header truncated: need 20 bytes at offset {}, have {}",
                off,
                n - off
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    let srcport = u16::from_be_bytes([frame[off], frame[off + 1]]);
    let dstport = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
    let seq = u32::from_be_bytes([
        frame[off + 4],
        frame[off + 5],
        frame[off + 6],
        frame[off + 7],
    ]);
    let ack = u32::from_be_bytes([
        frame[off + 8],
        frame[off + 9],
        frame[off + 10],
        frame[off + 11],
    ]);
    let data_off = (frame[off + 12] >> 4) as usize;
    let hdr_len = data_off * 4;
    if data_off < 5 || off + hdr_len > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "TCP data offset invalid or truncated: {} ({} bytes), {} available",
                data_off,
                hdr_len,
                n - off
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    // 12-bit flags: bit 8 = NS (low bit of byte 12), bits 7..0 = byte 13.
    let flags_raw = (((frame[off + 12] & 0x01) as u16) << 8) | frame[off + 13] as u16;
    let fin = (flags_raw & 0x001) != 0;
    let syn = (flags_raw & 0x002) != 0;
    let rst = (flags_raw & 0x004) != 0;
    let psh = (flags_raw & 0x008) != 0;
    let ack_f = (flags_raw & 0x010) != 0;
    let urg = (flags_raw & 0x020) != 0;
    let ece = (flags_raw & 0x040) != 0;
    let cwr = (flags_raw & 0x080) != 0;

    let window = u16::from_be_bytes([frame[off + 14], frame[off + 15]]);
    let checksum = u16::from_be_bytes([frame[off + 16], frame[off + 17]]);

    let payload_off = off + hdr_len;
    let payload = &frame[payload_off..n];
    let segment = &frame[off..n];

    // Checksum: an all-zero checksum field usually means sender-side offload → unverified.
    let (ck_status, ck_disp) = if checksum == 0 {
        (2u64, "Unverified")
    } else if valid_transport_checksum(src_ip, dst_ip, 6, segment) {
        (1u64, "Good")
    } else {
        (0u64, "Bad")
    };

    let outcome = ctx.state.flows.register_tcp(
        ctx.frame_number,
        ctx.ts,
        endpoint(src_ip, srcport),
        endpoint(dst_ip, dstport),
        seq,
        TcpFlags {
            syn,
            ack: ack_f,
            fin,
            rst,
        },
        payload,
        ctx.frame_len,
    );

    let ck_disp_str = format!("0x{:04x}", checksum);
    b.layer("tcp", "Transmission Control Protocol", off, off + hdr_len);
    b.field(
        "tcp.srcport",
        "Source Port",
        FieldValue::U64(srcport as u64),
        srcport.to_string(),
    );
    b.field(
        "tcp.dstport",
        "Destination Port",
        FieldValue::U64(dstport as u64),
        dstport.to_string(),
    );
    b.field(
        "tcp.port",
        "Source Port",
        FieldValue::U64(srcport as u64),
        srcport.to_string(),
    );
    b.field(
        "tcp.port",
        "Destination Port",
        FieldValue::U64(dstport as u64),
        dstport.to_string(),
    );
    b.field(
        "tcp.seq",
        "Sequence Number",
        FieldValue::U64(seq as u64),
        seq.to_string(),
    );
    b.field(
        "tcp.ack",
        "Acknowledgment Number",
        FieldValue::U64(ack as u64),
        ack.to_string(),
    );
    b.field(
        "tcp.hdr_len",
        "Header Length",
        FieldValue::U64(hdr_len as u64),
        hdr_len.to_string(),
    );
    b.field(
        "tcp.flags",
        "Flags",
        FieldValue::U64(flags_raw as u64),
        format!("0x{:04x}", flags_raw),
    );
    for (name, label, val) in [
        ("tcp.flags.syn", "Syn", syn),
        ("tcp.flags.ack", "Acknowledgment", ack_f),
        ("tcp.flags.fin", "Fin", fin),
        ("tcp.flags.rst", "Reset", rst),
        ("tcp.flags.psh", "Push", psh),
        ("tcp.flags.urg", "Urgent", urg),
        ("tcp.flags.ece", "Ecn-Echo", ece),
        ("tcp.flags.cwr", "Congestion Window Reduced", cwr),
    ] {
        b.field(name, label, FieldValue::Bool(val), if val { "1" } else { "0" });
    }
    b.field(
        "tcp.window_size_value",
        "Window",
        FieldValue::U64(window as u64),
        window.to_string(),
    );
    b.field(
        "tcp.checksum",
        "Checksum",
        FieldValue::Str(ck_disp_str.clone()),
        ck_disp_str,
    );
    b.field(
        "tcp.checksum.status",
        "Checksum Status",
        FieldValue::U64(ck_status),
        ck_disp,
    );
    b.field(
        "tcp.len",
        "TCP Segment Len",
        FieldValue::U64(payload.len() as u64),
        payload.len().to_string(),
    );
    b.field(
        "tcp.stream",
        "Stream index",
        FieldValue::U64(outcome.stream as u64),
        outcome.stream.to_string(),
    );
    if !payload.is_empty() {
        b.field(
            "tcp.payload",
            "TCP payload",
            FieldValue::Bytes(payload.to_vec()),
            super::data_display(payload),
        );
    }
    if outcome.retransmission {
        b.field(
            "tcp.analysis.retransmission",
            "TCP Retransmission",
            FieldValue::Bool(true),
            "1",
        );
    }

    if ck_status == 0 {
        b.expert(Severity::Warn, "Checksum", "Bad TCP checksum");
    }
    if outcome.retransmission {
        b.expert(Severity::Warn, "Sequence", "TCP Retransmission");
    }
    if outcome.out_of_order {
        b.expert(Severity::Note, "Sequence", "TCP Out-of-Order");
    }

    let mut flag_names: Vec<&str> = Vec::new();
    if syn {
        flag_names.push("SYN");
    }
    if fin {
        flag_names.push("FIN");
    }
    if rst {
        flag_names.push("RST");
    }
    if psh {
        flag_names.push("PSH");
    }
    if ack_f {
        flag_names.push("ACK");
    }
    if urg {
        flag_names.push("URG");
    }
    if ece {
        flag_names.push("ECE");
    }
    if cwr {
        flag_names.push("CWR");
    }
    let flags_str = if flag_names.is_empty() {
        "None".to_string()
    } else {
        flag_names.join(", ")
    };
    b.set_info_if_empty(format!(
        "{} → {} [{}] Seq={} Win={} Len={}",
        srcport,
        dstport,
        flags_str,
        seq,
        window,
        payload.len()
    ));

    if payload.is_empty() {
        // Header-only segment: if bytes remain past the header, show them as data; otherwise
        // the tcp layer already ends at frame_len.
        if payload_off < n {
            data::dissect(ctx, frame, payload_off, b);
        }
        return;
    }

    // Application dispatch: explicit ports first, then payload heuristics.
    let is_port = |ports: &[u16]| ports.contains(&srcport) || ports.contains(&dstport);
    let tls_port = is_port(&[443, 8443, 993, 995]);
    let http_port = is_port(&[80, 8000, 8080, 8888]);
    let ssh_port = is_port(&[22]);
    let dns_port = is_port(&[53]);

    if tls_port || looks_like_tls(payload) {
        tls::dissect(
            ctx,
            frame,
            payload_off,
            b,
            outcome.stream,
            outcome.direction == Direction::B2A,
        );
    } else if http_port || looks_like_http(payload) {
        http::dissect(ctx, frame, payload_off, b);
    } else if ssh_port || looks_like_ssh(payload) {
        ssh::dissect(ctx, frame, payload_off, b);
    } else if dns_port {
        b.expert(Severity::Note, "Protocol", "TCP DNS not dissected in v1");
        data::dissect(ctx, frame, payload_off, b);
    } else {
        data::dissect(ctx, frame, payload_off, b);
    }
}
