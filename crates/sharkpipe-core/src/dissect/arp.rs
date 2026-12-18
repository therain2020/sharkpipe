//! ARP (Ethernet/IPv4) dissection.

use super::{data, Ctx, PacketBuilder};
use crate::bytes::{ipv4_str, mac_str};
use crate::types::{FieldValue, Severity};

const ARP_HDR_LEN: usize = 28;

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let n = frame.len();
    if off >= n {
        return;
    }
    if off + 8 > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "ARP header truncated: need 28 bytes at offset {}, have {}",
                off,
                n - off
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    let htype = u16::from_be_bytes([frame[off], frame[off + 1]]);
    let ptype = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
    let hlen = frame[off + 4] as usize;
    let plen = frame[off + 5] as usize;

    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
        b.expert(
            Severity::Note,
            "Protocol",
            &format!(
                "Unsupported ARP hardware/protocol type (htype={}, ptype=0x{:04x}, hlen={}, plen={})",
                htype, ptype, hlen, plen
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }
    if off + ARP_HDR_LEN > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "ARP packet truncated: need 28 bytes at offset {}, have {}",
                off,
                n - off
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    let opcode = u16::from_be_bytes([frame[off + 6], frame[off + 7]]);
    let sha = mac_str(&frame[off + 8..off + 14]);
    let spa = ipv4_str(&frame[off + 14..off + 18]);
    let tha = mac_str(&frame[off + 18..off + 24]);
    let tpa = ipv4_str(&frame[off + 24..off + 28]);

    b.layer("arp", "Address Resolution Protocol", off, off + ARP_HDR_LEN);
    b.field(
        "arp.opcode",
        "Opcode",
        FieldValue::U64(opcode as u64),
        if opcode == 1 {
            "request (1)".to_string()
        } else if opcode == 2 {
            "reply (2)".to_string()
        } else {
            opcode.to_string()
        },
    );
    b.field(
        "arp.src.hw_mac",
        "Sender MAC address",
        FieldValue::Str(sha.clone()),
        sha.clone(),
    );
    b.field(
        "arp.dst.hw_mac",
        "Target MAC address",
        FieldValue::Str(tha.clone()),
        tha.clone(),
    );
    b.field(
        "arp.src.proto_ipv4",
        "Sender IP address",
        FieldValue::Str(spa.clone()),
        spa.clone(),
    );
    b.field(
        "arp.dst.proto_ipv4",
        "Target IP address",
        FieldValue::Str(tpa.clone()),
        tpa.clone(),
    );

    let info = match opcode {
        1 => format!("Who has {}? Tell {}", tpa, spa),
        2 => format!("{} is at {}", spa, sha),
        _ => format!("ARP opcode {}", opcode),
    };
    b.set_info(info);

    // Ethernet minimum-frame padding (if any) becomes a trailing data layer.
    if off + ARP_HDR_LEN < n {
        data::dissect(ctx, frame, off + ARP_HDR_LEN, b);
    }
}
