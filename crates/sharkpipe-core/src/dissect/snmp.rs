//! SNMP dissection (BER-based, M12b). Handles SNMPv1/v2c community messages:
//! version, community, PDU type, request-id / error-status / error-index and
//! variable bindings (OID -> `snmp.name`, value -> `snmp.value`), plus the
//! SNMPv3 message header and USM security parameters (M27).

use super::ber::{self, Class, Tlv};
use super::{data, Ctx, PacketBuilder};
use crate::bytes::{hex, ipv4_str};
use crate::types::{FieldValue, Severity};

fn pdu_type_name(tag_number: u32) -> &'static str {
    match tag_number {
        0 => "GetRequest",
        1 => "GetNextRequest",
        2 => "GetResponse",
        3 => "SetRequest",
        4 => "Trap-V1",
        5 => "GetBulkRequest",
        6 => "InformRequest",
        7 => "Trap-V2",
        8 => "Report",
        _ => "Unknown",
    }
}

fn version_label(v: i64) -> String {
    match v {
        0 => "v1".to_string(),
        1 => "v2c".to_string(),
        3 => "v3".to_string(),
        other => format!("v{}", other),
    }
}

fn hex_prefixed(d: &[u8]) -> String {
    format!("0x{}", hex(d))
}

fn is_printable_text(d: &[u8]) -> bool {
    !d.is_empty()
        && d.iter()
            .all(|&b| b == b'\t' || b == b'\r' || b == b'\n' || (0x20..=0x7e).contains(&b))
}

fn format_value(tlv: &Tlv<'_>) -> String {
    let t = tlv.tag;
    match t.class {
        Class::Universal => match t.number {
            ber::TAG_INTEGER | ber::TAG_ENUMERATED => match ber::decode_signed_bytes(tlv.value) {
                Some(v) => v.to_string(),
                None => hex_prefixed(tlv.value),
            },
            ber::TAG_OCTET_STRING => match tlv.as_octet_string() {
                Some(bytes) => {
                    if bytes.is_empty() {
                        String::new()
                    } else if is_printable_text(&bytes) {
                        String::from_utf8_lossy(&bytes).into_owned()
                    } else {
                        hex_prefixed(&bytes)
                    }
                }
                None => hex_prefixed(tlv.value),
            },
            ber::TAG_NULL => "NULL".to_string(),
            ber::TAG_OBJECT_IDENTIFIER => match tlv.as_oid() {
                Some(oid) => oid,
                None => hex_prefixed(tlv.value),
            },
            ber::TAG_BOOLEAN => match tlv.as_bool() {
                Some(v) => {
                    if v {
                        "TRUE".to_string()
                    } else {
                        "FALSE".to_string()
                    }
                }
                None => hex_prefixed(tlv.value),
            },
            _ => hex_prefixed(tlv.value),
        },
        // Application-class tag numbers (0x40..0x46 encode class=Application,
        // so the tag number is 0..=6).
        Class::Application => match t.number {
            // IpAddress (0x40)
            0 => {
                if tlv.value.len() == 4 {
                    ipv4_str(tlv.value)
                } else {
                    hex_prefixed(tlv.value)
                }
            }
            // Counter32 (0x41), Gauge32/Unsigned32 (0x42), TimeTicks (0x43)
            1 | 2 | 3 => match ber::decode_unsigned_bytes(tlv.value) {
                Some(v) => v.to_string(),
                None => hex_prefixed(tlv.value),
            },
            // Opaque (0x44)
            4 => hex_prefixed(tlv.value),
            // Counter64 (0x46)
            6 => match ber::decode_unsigned_bytes(tlv.value) {
                Some(v) => v.to_string(),
                None => hex_prefixed(tlv.value),
            },
            _ => hex_prefixed(tlv.value),
        },
        Class::ContextSpecific if !t.constructed => match t.number {
            0 => "noSuchObject".to_string(),
            1 => "noSuchInstance".to_string(),
            2 => "endOfMibView".to_string(),
            _ => hex_prefixed(tlv.value),
        },
        _ => hex_prefixed(tlv.value),
    }
}

fn emit_varbind_list(list: &Tlv<'_>, b: &mut PacketBuilder) {
    if !list.is_constructed() {
        return;
    }
    for vb in list.children() {
        if !vb.is_constructed() {
            continue;
        }
        let parts = vb.children();
        if parts.len() < 2 {
            continue;
        }
        if let Some(oid) = parts[0].as_oid() {
            b.field(
                "snmp.name",
                "Object Name",
                FieldValue::Str(oid.clone()),
                oid,
            );
        }
        let value = format_value(&parts[1]);
        b.field(
            "snmp.value",
            "Value",
            FieldValue::Str(value.clone()),
            value,
        );
    }
}

fn fallback(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder, msg: &str) {
    data::dissect(ctx, frame, off, b);
    b.expert(Severity::Note, "Malformed", msg);
}

fn integer_child(tlv: &Tlv<'_>) -> Option<i64> {
    if tlv.is_universal(ber::TAG_INTEGER) || tlv.is_universal(ber::TAG_ENUMERATED) {
        ber::decode_signed_bytes(tlv.value)
    } else {
        None
    }
}

/// Decode an SNMPv3 message body: `HeaderData` (`msgGlobalData`), the USM
/// `msgSecurityParameters` OCTET STRING, and the privacy flag. Encrypted
/// scoped PDUs are annotated with an expert Note.
fn decode_v3(children: &[Tlv<'_>], b: &mut PacketBuilder) {
    let mut msg_id: Option<u64> = None;
    let mut msg_flags: Option<u64> = None;
    let mut user: Option<String> = None;
    let mut malformed = false;

    // HeaderData ::= SEQUENCE { msgID, msgMaxSize, msgFlags, msgSecurityModel }
    match children.get(1) {
        Some(header) if header.is_universal(ber::TAG_SEQUENCE) && header.tag.constructed => {
            let h = header.children();
            if let Some(v) = h.first().and_then(integer_child).and_then(|v| u64::try_from(v).ok()) {
                msg_id = Some(v);
                b.field("snmp.msg_id", "Message ID", FieldValue::U64(v), v.to_string());
            }
            if let Some(v) = h
                .get(1)
                .and_then(integer_child)
                .and_then(|v| u64::try_from(v).ok())
            {
                b.field(
                    "snmp.msg_max_size",
                    "Maximum Message Size",
                    FieldValue::U64(v),
                    v.to_string(),
                );
            }
            if let Some(flags_bytes) = h.get(2).and_then(|t| t.as_octet_string()) {
                if let Some(&f) = flags_bytes.first() {
                    msg_flags = Some(f as u64);
                    b.field(
                        "snmp.msg_flags",
                        "Message Flags",
                        FieldValue::U64(f as u64),
                        (f as u64).to_string(),
                    );
                } else {
                    malformed = true;
                }
            } else {
                malformed = true;
            }
            if let Some(v) = h
                .get(3)
                .and_then(integer_child)
                .and_then(|v| u64::try_from(v).ok())
            {
                b.field(
                    "snmp.msg_security_model",
                    "Security Model",
                    FieldValue::U64(v),
                    v.to_string(),
                );
            }
            if h.len() < 4 {
                malformed = true;
            }
        }
        _ => malformed = true,
    }

    // msgSecurityParameters OCTET STRING wraps the USM SEQUENCE.
    match children.get(2).and_then(|t| t.as_octet_string()) {
        Some(usm_bytes) => match ber::parse_tlv(&usm_bytes) {
            Some(seq) if seq.is_universal(ber::TAG_SEQUENCE) && seq.tag.constructed => {
                let kids = seq.children();
                if kids.len() < 4 {
                    malformed = true;
                }
                if let Some(u) = kids.get(3).and_then(|t| t.as_octet_string()) {
                    let s = String::from_utf8_lossy(&u).into_owned();
                    b.field(
                        "snmp.msg_user_name",
                        "User Name",
                        FieldValue::Str(s.clone()),
                        s.clone(),
                    );
                    user = Some(s);
                } else if kids.len() >= 4 {
                    malformed = true;
                }
                if let Some(ap) = kids.get(4).and_then(|t| t.as_octet_string()) {
                    let h = hex(&ap);
                    b.field(
                        "snmp.msg_auth_params",
                        "Authentication Parameters",
                        FieldValue::Str(h.clone()),
                        h,
                    );
                }
                if let Some(pp) = kids.get(5).and_then(|t| t.as_octet_string()) {
                    let h = hex(&pp);
                    b.field(
                        "snmp.msg_priv_params",
                        "Privacy Parameters",
                        FieldValue::Str(h.clone()),
                        h,
                    );
                }
            }
            _ => malformed = true,
        },
        None => malformed = true,
    }

    if let Some(flags) = msg_flags {
        if flags & 0x02 != 0 {
            b.expert(
                Severity::Note,
                "Protocol",
                "SNMPv3 encrypted PDU not decoded",
            );
        }
    }
    if malformed {
        b.expert(
            Severity::Note,
            "Malformed",
            "SNMPv3 message header/security parameters truncated or malformed",
        );
    }

    let mut info = String::from("SNMPv3");
    if let Some(id) = msg_id {
        info.push_str(&format!(" msgID={}", id));
    }
    if let Some(u) = user {
        if !u.is_empty() {
            info.push_str(&format!(" user={}", u));
        }
    }
    b.set_info(info);
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end || end - off < 2 {
        fallback(
            ctx,
            frame,
            off,
            b,
            "SNMP message truncated/malformed",
        );
        return;
    }
    let p = &frame[off..end];

    let Some(msg) = ber::parse_tlv(p) else {
        fallback(ctx, frame, off, b, "SNMP message is not valid BER");
        return;
    };
    if !msg.is_universal(ber::TAG_SEQUENCE) || !msg.tag.constructed {
        fallback(ctx, frame, off, b, "SNMP message is not a BER SEQUENCE");
        return;
    }
    let children = msg.children();
    if children.len() < 2 {
        fallback(ctx, frame, off, b, "SNMP message missing version/community");
        return;
    }
    let Some(version) = integer_child(&children[0]) else {
        fallback(ctx, frame, off, b, "SNMP version is not an INTEGER");
        return;
    };

    // SNMPv3 has a different envelope (global data / security params / scoped PDU).
    if version == 3 {
        b.layer("snmp", "Simple Network Management Protocol", off, end);
        b.field(
            "snmp.version",
            "Version",
            FieldValue::U64(version as u64),
            version.to_string(),
        );
        decode_v3(&children, b);
        return;
    }

    let Some(community_bytes) = children[1].as_octet_string() else {
        fallback(ctx, frame, off, b, "SNMP community is not an OCTET STRING");
        return;
    };
    let community = String::from_utf8_lossy(&community_bytes).into_owned();

    let Some(pdu) = children.get(2) else {
        fallback(ctx, frame, off, b, "SNMP message missing PDU");
        return;
    };
    if pdu.tag.class != Class::ContextSpecific
        || !pdu.tag.constructed
        || pdu.tag.number > 8
    {
        fallback(ctx, frame, off, b, "SNMP PDU tag invalid");
        return;
    }
    let tag_number = pdu.tag.number;
    let tag_byte = 0xa0u8 | (tag_number as u8);

    b.layer("snmp", "Simple Network Management Protocol", off, end);
    b.field(
        "snmp.version",
        "Version",
        FieldValue::U64(version as u64),
        version.to_string(),
    );
    b.field(
        "snmp.community",
        "Community",
        FieldValue::Str(community.clone()),
        community.clone(),
    );
    b.field(
        "snmp.pdu_type",
        "PDU type",
        FieldValue::U64(tag_byte as u64),
        pdu_type_name(tag_number),
    );

    let pdu_fields = pdu.children();
    let mut request_id: Option<i64> = None;
    let mut malformed = false;

    if tag_number == 4 {
        // Trap-PDU (v1): enterprise, agent-addr, generic-trap, specific-trap,
        // time-stamp, variable-bindings.
        if let Some(last) = pdu_fields.last() {
            if last.is_universal(ber::TAG_SEQUENCE) {
                emit_varbind_list(last, b);
            }
        }
    } else {
        if pdu_fields.len() < 4 {
            malformed = true;
        }
        let req = pdu_fields.first().and_then(integer_child);
        if let Some(rid) = req {
            request_id = Some(rid);
            b.field(
                "snmp.request_id",
                "Request ID",
                FieldValue::U64(rid as u64),
                rid.to_string(),
            );
        } else if !pdu_fields.is_empty() {
            malformed = true;
        }
        // GetBulkRequest reuses these slots as non-repeaters / max-repetitions;
        // only emit error-status/error-index when they carry their RFC meaning.
        if tag_number != 5 {
            if let Some(es) = pdu_fields.get(1).and_then(integer_child) {
                b.field(
                    "snmp.error_status",
                    "Error Status",
                    FieldValue::U64(es as u64),
                    es.to_string(),
                );
            }
            if let Some(ei) = pdu_fields.get(2).and_then(integer_child) {
                b.field(
                    "snmp.error_index",
                    "Error Index",
                    FieldValue::U64(ei as u64),
                    ei.to_string(),
                );
            }
        }
        if let Some(list) = pdu_fields.get(3) {
            if list.is_universal(ber::TAG_SEQUENCE) && list.tag.constructed {
                emit_varbind_list(list, b);
            } else {
                malformed = true;
            }
        }
    }

    if malformed {
        b.expert(
            Severity::Note,
            "Malformed",
            "SNMP PDU fields truncated/malformed",
        );
    }

    let mut info = format!(
        "SNMP{} {}",
        version_label(version),
        pdu_type_name(tag_number)
    );
    if let Some(rid) = request_id {
        info.push_str(&format!(" request-id={}", rid));
    }
    b.set_info(info);
}
