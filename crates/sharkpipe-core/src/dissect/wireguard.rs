//! WireGuard dissection (M12b). WireGuard runs over UDP with four message
//! types, all little-endian:
//! - 1 Handshake Initiation (148 bytes)
//! - 2 Handshake Response (92 bytes)
//! - 3 Cookie Reply (64 bytes)
//! - 4 Transport Data (16-byte header + encrypted payload)

use super::{data, Ctx, PacketBuilder};
use crate::types::{FieldValue, Severity};

const TYPE_HANDSHAKE_INIT: u32 = 1;
const TYPE_HANDSHAKE_RESPONSE: u32 = 2;
const TYPE_COOKIE_REPLY: u32 = 3;
const TYPE_TRANSPORT_DATA: u32 = 4;

const MIN_HANDSHAKE_INIT: usize = 148;
const MIN_HANDSHAKE_RESPONSE: usize = 92;
const MIN_COOKIE_REPLY: usize = 64;
const MIN_TRANSPORT_DATA: usize = 16;

fn message_type_name(t: u32) -> &'static str {
    match t {
        TYPE_HANDSHAKE_INIT => "Handshake Initiation",
        TYPE_HANDSHAKE_RESPONSE => "Handshake Response",
        TYPE_COOKIE_REPLY => "Cookie Reply",
        TYPE_TRANSPORT_DATA => "Transport Data",
        _ => "Unknown",
    }
}

fn required_len(t: u32) -> Option<usize> {
    match t {
        TYPE_HANDSHAKE_INIT => Some(MIN_HANDSHAKE_INIT),
        TYPE_HANDSHAKE_RESPONSE => Some(MIN_HANDSHAKE_RESPONSE),
        TYPE_COOKIE_REPLY => Some(MIN_COOKIE_REPLY),
        TYPE_TRANSPORT_DATA => Some(MIN_TRANSPORT_DATA),
        _ => None,
    }
}

fn le_u32_at(p: &[u8], o: usize) -> Option<u32> {
    let e = o.checked_add(4)?;
    let s = p.get(o..e)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le_u64_at(p: &[u8], o: usize) -> Option<u64> {
    let e = o.checked_add(8)?;
    let s = p.get(o..e)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Heuristic: first four bytes are the little-endian message type (1..=4),
/// i.e. `p[0]` in 1..=4 and `p[1..4] == [0, 0, 0]`.
pub fn looks_like(p: &[u8]) -> bool {
    p.len() >= 4 && p[1] == 0 && p[2] == 0 && p[3] == 0 && matches!(p[0], 1..=4)
}

fn emit_index(b: &mut PacketBuilder, name: &str, label: &str, v: u32) {
    b.field(
        name,
        label,
        FieldValue::U64(v as u64),
        format!("0x{:08x}", v),
    );
}

fn emit_counter(b: &mut PacketBuilder, v: u64) {
    b.field(
        "wireguard.counter",
        "Counter",
        FieldValue::U64(v),
        v.to_string(),
    );
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end || end - off < 4 {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let p = &frame[off..end];
    if !looks_like(p) {
        data::dissect(ctx, frame, off, b);
        b.expert(Severity::Note, "Malformed", "WireGuard header invalid");
        return;
    }
    let msg_type = p[0] as u32;
    let Some(need) = required_len(msg_type) else {
        data::dissect(ctx, frame, off, b);
        b.expert(Severity::Note, "Malformed", "WireGuard message type unknown");
        return;
    };
    if p.len() < need {
        data::dissect(ctx, frame, off, b);
        b.expert(
            Severity::Note,
            "Malformed",
            &format!(
                "WireGuard {} truncated: {} bytes, need {}",
                message_type_name(msg_type),
                p.len(),
                need
            ),
        );
        return;
    }

    b.layer("wireguard", "WireGuard", off, end);
    let type_label = message_type_name(msg_type);
    b.field(
        "wireguard.type",
        "Message Type",
        FieldValue::U64(msg_type as u64),
        type_label,
    );

    let info = match msg_type {
        TYPE_HANDSHAKE_INIT => {
            let sender = le_u32_at(p, 4).unwrap_or(0);
            emit_index(b, "wireguard.sender_index", "Sender Index", sender);
            format!("{} sender=0x{:08x}", type_label, sender)
        }
        TYPE_HANDSHAKE_RESPONSE => {
            let sender = le_u32_at(p, 4).unwrap_or(0);
            let receiver = le_u32_at(p, 8).unwrap_or(0);
            emit_index(b, "wireguard.sender_index", "Sender Index", sender);
            emit_index(b, "wireguard.receiver_index", "Receiver Index", receiver);
            format!(
                "{} sender=0x{:08x} receiver=0x{:08x}",
                type_label, sender, receiver
            )
        }
        TYPE_COOKIE_REPLY => {
            let receiver = le_u32_at(p, 4).unwrap_or(0);
            emit_index(b, "wireguard.receiver_index", "Receiver Index", receiver);
            format!("{} receiver=0x{:08x}", type_label, receiver)
        }
        TYPE_TRANSPORT_DATA => {
            let receiver = le_u32_at(p, 4).unwrap_or(0);
            let counter = le_u64_at(p, 8).unwrap_or(0);
            emit_index(b, "wireguard.receiver_index", "Receiver Index", receiver);
            emit_counter(b, counter);
            format!(
                "{} receiver=0x{:08x} counter={}",
                type_label, receiver, counter
            )
        }
        _ => type_label.to_string(),
    };
    b.set_info(info);
}
