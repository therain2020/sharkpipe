//! DHCPv6 (RFC 8415) dissection (UDP ports 546/547).
//!
//! Header: 1-byte message type + 3-byte transaction id, followed by TLV
//! options (code u16, length u16, value). Option 1 (Client Identifier) and
//! option 2 (Server Identifier) are additionally exposed as hex strings.

use super::{data, Ctx, PacketBuilder};
use crate::bytes::{be_u16, hex};
use crate::types::{FieldValue, Severity};

const HDR_LEN: usize = 4;

fn msg_type_name(t: u8) -> &'static str {
    match t {
        1 => "Solicit",
        2 => "Advertise",
        3 => "Request",
        4 => "Confirm",
        5 => "Renew",
        6 => "Rebind",
        7 => "Reply",
        8 => "Release",
        9 => "Decline",
        10 => "Reconfigure",
        11 => "Information-request",
        12 => "Relay-forward",
        13 => "Relay-reply",
        _ => "Unknown",
    }
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end || end - off < HDR_LEN {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let p = &frame[off..end];

    b.layer("dhcpv6", "DHCPv6", off, end);

    let msgtype = p[0];
    let tid = hex(&p[1..4]);
    b.field(
        "dhcpv6.msgtype",
        "Message Type",
        FieldValue::U64(msgtype as u64),
        msg_type_name(msgtype),
    );
    b.field(
        "dhcpv6.transaction_id",
        "Transaction ID",
        FieldValue::Str(tid.clone()),
        tid.clone(),
    );

    let mut pos = HDR_LEN;
    let mut truncated = false;
    while pos < p.len() {
        if pos + 4 > p.len() {
            truncated = true;
            break;
        }
        let code = be_u16(&p[pos..pos + 2]).unwrap_or(0);
        let olen = be_u16(&p[pos + 2..pos + 4]).unwrap_or(0) as usize;
        let vstart = pos + 4;
        let vend = match vstart.checked_add(olen) {
            Some(e) if e <= p.len() => e,
            _ => {
                truncated = true;
                break;
            }
        };
        let value = &p[vstart..vend];
        b.field(
            "dhcpv6.option.code",
            "Option Code",
            FieldValue::U64(code as u64),
            code.to_string(),
        );
        match code {
            1 => {
                let h = hex(value);
                b.field(
                    "dhcpv6.client_id",
                    "Client Identifier",
                    FieldValue::Str(h.clone()),
                    h,
                );
            }
            2 => {
                let h = hex(value);
                b.field(
                    "dhcpv6.server_id",
                    "Server Identifier",
                    FieldValue::Str(h.clone()),
                    h,
                );
            }
            _ => {}
        }
        pos = vend;
    }

    if truncated {
        b.expert(Severity::Note, "Malformed", "DHCPv6 options truncated");
    }
    b.set_info(format!(
        "DHCPv6 {} - Transaction ID 0x{}",
        msg_type_name(msgtype),
        tid
    ));
}
