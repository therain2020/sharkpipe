use crate::flow::FlowTable;
use crate::types::{FieldValue, Packet};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: String,
    pub category: String,
    pub title: String,
    pub frames: Vec<u32>,
    pub detail: String,
}

fn preview_frames(frames: &[u32], cap: usize) -> Vec<u32> {
    frames.iter().copied().take(cap).collect()
}

fn field_u64(p: &Packet, name: &str) -> Option<u64> {
    match p.field(name)?.value {
        FieldValue::U64(v) => Some(v),
        FieldValue::I64(v) => Some(v as u64),
        _ => None,
    }
}

fn field_is_true(p: &Packet, name: &str) -> bool {
    matches!(p.field(name).map(|f| &f.value), Some(FieldValue::Bool(true)))
}

fn sev_rank(s: &str) -> u8 {
    match s {
        "medium" => 0,
        "low" => 1,
        _ => 2,
    }
}

pub fn detect_findings(frames: &[Packet], _flows: &FlowTable) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();

    let push = |out: &mut Vec<Finding>, severity: &str, category: &str, title: &str, ids: &[u32], detail: String| {
        if ids.is_empty() {
            return;
        }
        out.push(Finding {
            severity: severity.to_string(),
            category: category.to_string(),
            title: title.to_string(),
            frames: preview_frames(ids, 20),
            detail,
        });
    };

    // TCP retransmissions
    let mut ids = Vec::new();
    for p in frames {
        if field_is_true(p, "tcp.analysis.retransmission") {
            ids.push(p.meta.number);
        }
    }
    push(
        &mut out,
        "low",
        "tcp_retransmission",
        "TCP retransmission detected",
        &ids,
        format!("{} retransmitted segment(s)", ids.len()),
    );

    // TCP duplicate ACKs (M17)
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| field_is_true(p, "tcp.analysis.duplicate_ack"))
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "low",
        "tcp_dup_ack",
        "TCP duplicate ACKs",
        &ids,
        format!("{} duplicate ACK(s)", ids.len()),
    );

    // TCP out-of-order segments (M17)
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| field_is_true(p, "tcp.analysis.out_of_order"))
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "low",
        "tcp_out_of_order",
        "TCP out-of-order segments",
        &ids,
        format!("{} out-of-order segment(s)", ids.len()),
    );

    // TCP zero window advertised (M17)
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| field_is_true(p, "tcp.analysis.zero_window"))
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "medium",
        "tcp_zero_window",
        "TCP zero window advertised",
        &ids,
        format!("{} zero-window segment(s)", ids.len()),
    );

    // TCP RST
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| field_is_true(p, "tcp.flags.rst"))
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "info",
        "tcp_rst",
        "TCP connection reset (RST)",
        &ids,
        format!("{} RST segment(s)", ids.len()),
    );

    // DNS NXDOMAIN / SERVFAIL
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| field_u64(p, "dns.flags.rcode") == Some(3))
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "info",
        "dns_nxdomain",
        "DNS NXDOMAIN responses",
        &ids,
        format!("{} NXDOMAIN response(s)", ids.len()),
    );
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| field_u64(p, "dns.flags.rcode") == Some(2))
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "low",
        "dns_servfail",
        "DNS SERVFAIL responses",
        &ids,
        format!("{} SERVFAIL response(s)", ids.len()),
    );

    // TLS deprecated version
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| {
            if let Some(f) = p.field("tls.handshake.version") {
                if let Some(s) = f.value.as_str() {
                    let t = s.trim();
                    let hexpart = t
                        .strip_prefix("0x")
                        .or_else(|| t.strip_prefix("0X"))
                        .unwrap_or(t);
                    let v = u16::from_str_radix(hexpart, 16).unwrap_or(0);
                    return v != 0 && v <= 0x0302;
                }
            }
            false
        })
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "low",
        "tls_deprecated_version",
        "TLS handshake with deprecated version (<= TLS 1.1)",
        &ids,
        format!("{} handshake(s) using TLS 1.1 or older", ids.len()),
    );

    // TLS ClientHello on 443 without SNI
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| {
            field_u64(p, "tls.handshake.type") == Some(1)
                && p.field("tls.handshake.extensions_server_name").is_none()
                && (field_u64(p, "tcp.dstport") == Some(443) || field_u64(p, "tcp.srcport") == Some(443))
        })
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "low",
        "tls_no_sni",
        "TLS ClientHello on port 443 without SNI",
        &ids,
        format!("{} ClientHello(s) without SNI", ids.len()),
    );

    // HTTP cleartext
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| p.has_protocol("http"))
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "info",
        "http_cleartext",
        "Unencrypted HTTP traffic",
        &ids,
        format!("{} HTTP frame(s)", ids.len()),
    );

    // Cleartext SMTP (ports 25 / 587 with an smtp layer)
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| {
            p.has_protocol("smtp")
                && (field_u64(p, "tcp.srcport").map(|v| v == 25 || v == 587).unwrap_or(false)
                    || field_u64(p, "tcp.dstport").map(|v| v == 25 || v == 587).unwrap_or(false))
        })
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "info",
        "smtp_cleartext",
        "Cleartext SMTP traffic",
        &ids,
        format!("{} SMTP frame(s)", ids.len()),
    );

    // Cleartext MQTT (port 1883 with an mqtt layer)
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| {
            p.has_protocol("mqtt")
                && (field_u64(p, "tcp.srcport") == Some(1883)
                    || field_u64(p, "tcp.dstport") == Some(1883))
        })
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "info",
        "mqtt_cleartext",
        "Cleartext MQTT traffic",
        &ids,
        format!("{} MQTT frame(s)", ids.len()),
    );

    // HTTP Basic auth
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| {
            p.field("http.authorization")
                .map(|f| f.display.to_ascii_lowercase().starts_with("basic"))
                .unwrap_or(false)
        })
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "low",
        "http_basic_auth",
        "HTTP Basic authorization header in cleartext",
        &ids,
        format!("{} request(s) with Authorization: Basic", ids.len()),
    );

    // ICMP / ICMPv6 unreachable
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| {
            field_u64(p, "icmp.type") == Some(3) || field_u64(p, "icmpv6.type") == Some(1)
        })
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "info",
        "icmp_unreachable",
        "ICMP destination unreachable",
        &ids,
        format!("{} unreachable message(s)", ids.len()),
    );

    // Bad checksums
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| {
            ["ip.checksum.status", "tcp.checksum.status", "udp.checksum.status"]
                .iter()
                .any(|f| field_u64(p, f) == Some(0))
        })
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "low",
        "checksum_bad",
        "Bad checksum detected",
        &ids,
        format!(
            "{} frame(s) with an invalid checksum (note: NIC checksum offload can cause false positives)",
            ids.len()
        ),
    );

    // Truncated capture
    let ids: Vec<u32> = frames
        .iter()
        .filter(|p| p.is_truncated())
        .map(|p| p.meta.number)
        .collect();
    push(
        &mut out,
        "info",
        "truncated_capture",
        "Truncated frames in capture",
        &ids,
        format!("{} frame(s) captured shorter than original length", ids.len()),
    );

    out.sort_by(|a, b| {
        sev_rank(&a.severity)
            .cmp(&sev_rank(&b.severity))
            .then(a.category.cmp(&b.category))
    });
    out
}
