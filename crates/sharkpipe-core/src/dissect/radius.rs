//! RADIUS dissection (RFC 2865, M12b). 20-byte header (code, id, length,
//! authenticator) followed by Type-Length-Value attributes.

use super::{data, Ctx, PacketBuilder};
use crate::bytes::{hex, ipv4_str};
use crate::types::{FieldValue, Severity};

const HDR_LEN: usize = 20;

fn code_name(code: u8) -> &'static str {
    match code {
        1 => "Access-Request",
        2 => "Access-Accept",
        3 => "Access-Reject",
        4 => "Accounting-Request",
        5 => "Accounting-Response",
        11 => "Access-Challenge",
        12 => "Status-Server",
        13 => "Status-Client",
        40 => "Disconnect-Request",
        41 => "Disconnect-ACK",
        42 => "Disconnect-NAK",
        43 => "CoA-Request",
        44 => "CoA-ACK",
        45 => "CoA-NAK",
        50 => "IP-Assignment-Request",
        51 => "IP-Assignment-ACK",
        52 => "IP-Assignment-NAK",
        _ => "Unknown",
    }
}

fn is_textish(d: &[u8]) -> bool {
    d.iter().all(|&b| b == 0 || (0x20..=0x7e).contains(&b))
}

/// Render an AVP value into its textual form: IPv4 for address attributes,
/// text when printable, otherwise hex.
fn avp_value_text(attr_type: u8, v: &[u8]) -> String {
    match attr_type {
        4 | 8 if v.len() == 4 => ipv4_str(v),
        _ => {
            if is_textish(v) {
                let end = v.iter().rposition(|&b| b != 0).map(|i| i + 1).unwrap_or(0);
                String::from_utf8_lossy(&v[..end]).into_owned()
            } else {
                format!("0x{}", hex(v))
            }
        }
    }
}

fn fallback(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder, msg: &str) {
    data::dissect(ctx, frame, off, b);
    b.expert(Severity::Note, "Malformed", msg);
}

fn emit_string_field(b: &mut PacketBuilder, name: &str, label: &str, value: String) {
    b.field(name, label, FieldValue::Str(value.clone()), value);
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end || end - off < HDR_LEN {
        fallback(ctx, frame, off, b, "RADIUS packet truncated (need 20-byte header)");
        return;
    }
    let p = &frame[off..end];
    let code = p[0];
    let id = p[1];
    let length = u16::from_be_bytes([p[2], p[3]]) as usize;
    if length < HDR_LEN {
        fallback(ctx, frame, off, b, "RADIUS length field is smaller than header");
        return;
    }

    b.layer("radius", "RADIUS", off, end);

    let code_label = code_name(code);
    b.field(
        "radius.code",
        "Code",
        FieldValue::U64(code as u64),
        if code_label == "Unknown" {
            code.to_string()
        } else {
            code_label.to_string()
        },
    );
    b.field(
        "radius.id",
        "Identifier",
        FieldValue::U64(id as u64),
        id.to_string(),
    );
    b.field(
        "radius.length",
        "Length",
        FieldValue::U64(length as u64),
        length.to_string(),
    );
    let auth = hex(&p[4..20]);
    b.field(
        "radius.authenticator",
        "Authenticator",
        FieldValue::Str(auth.clone()),
        auth,
    );

    let limit = length.min(p.len());
    if length > p.len() {
        b.expert(
            Severity::Note,
            "Malformed",
            &format!(
                "RADIUS length field ({}) exceeds payload ({} bytes); parsing available bytes",
                length,
                p.len()
            ),
        );
    }

    let mut pos = HDR_LEN;
    let mut notes: Vec<String> = Vec::new();
    while pos < limit {
        if pos + 2 > limit {
            notes.push("RADIUS AVP header truncated".to_string());
            break;
        }
        let attr_type = p[pos];
        let attr_len = p[pos + 1] as usize;
        if attr_len < 2 {
            notes.push(format!(
                "RADIUS AVP type {} has invalid length {} (< 2)",
                attr_type, attr_len
            ));
            break;
        }
        let vend = match pos.checked_add(attr_len) {
            Some(e) if e <= limit => e,
            _ => {
                notes.push(format!(
                    "RADIUS AVP type {} length {} exceeds packet",
                    attr_type, attr_len
                ));
                break;
            }
        };
        let v = &p[pos + 2..vend];
        let text = avp_value_text(attr_type, v);

        b.field(
            "radius.avp.type",
            "Attribute Type",
            FieldValue::U64(attr_type as u64),
            attr_type.to_string(),
        );
        b.field(
            "radius.avp.value",
            "Attribute Value",
            FieldValue::Str(text.clone()),
            text.clone(),
        );
        match attr_type {
            1 => emit_string_field(b, "radius.user_name", "User Name", text),
            30 => emit_string_field(b, "radius.called_station_id", "Called Station ID", text),
            31 => emit_string_field(b, "radius.calling_station_id", "Calling Station ID", text),
            4 => {
                if v.len() == 4 {
                    emit_string_field(b, "radius.nas_ip_address", "NAS IP Address", ipv4_str(v));
                }
            }
            _ => {}
        }
        pos = vend;
    }
    for n in &notes {
        b.expert(Severity::Note, "Malformed", n);
    }

    let info = match code_label {
        "Unknown" => format!("RADIUS code {} id={}", code, id),
        name => format!("{} id={}", name, id),
    };
    b.set_info(info);
}
