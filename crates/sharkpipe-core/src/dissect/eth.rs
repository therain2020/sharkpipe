//! Ethernet II (DIX) and IEEE 802.1Q VLAN dissection.

use super::{arp, data, ipv4, ipv6, Ctx, PacketBuilder};
use crate::bytes::mac_str;
use crate::types::{FieldValue, Severity};

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_VLAN: u16 = 0x8100;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;

const ETH_HDR_LEN: usize = 14;
const VLAN_TAG_LEN: usize = 4;
const MAX_VLAN_TAGS: usize = 4;

fn hex_ethertype(ethertype: u16) -> String {
    format!("0x{:04x}", ethertype)
}

/// Hand the bytes after an L2 header (or after a VLAN tag) to the next dissector.
fn next_layer(
    ctx: &mut Ctx,
    frame: &[u8],
    off: usize,
    ethertype: u16,
    b: &mut PacketBuilder,
    vlan_depth: usize,
) {
    match ethertype {
        ETHERTYPE_VLAN if vlan_depth < MAX_VLAN_TAGS => {
            dissect_vlan(ctx, frame, off, b, vlan_depth + 1);
        }
        ETHERTYPE_VLAN => {
            // More than MAX_VLAN_TAGS stacked tags: leave the remainder as data.
            data::dissect(ctx, frame, off, b);
        }
        ETHERTYPE_IPV4 => ipv4::dissect(ctx, frame, off, b),
        ETHERTYPE_IPV6 => ipv6::dissect(ctx, frame, off, b),
        ETHERTYPE_ARP => arp::dissect(ctx, frame, off, b),
        _ => data::dissect(ctx, frame, off, b),
    }
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let n = frame.len();
    if off + ETH_HDR_LEN > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "Ethernet II header truncated: need 14 bytes at offset {}, have {}",
                off,
                n.saturating_sub(off)
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    let dst = mac_str(&frame[off..off + 6]);
    let src = mac_str(&frame[off + 6..off + 12]);
    let ethertype = u16::from_be_bytes([frame[off + 12], frame[off + 13]]);
    let type_disp = hex_ethertype(ethertype);

    b.layer("eth", "Ethernet II", off, off + ETH_HDR_LEN);
    b.field(
        "eth.dst",
        "Destination",
        FieldValue::Str(dst.clone()),
        dst.clone(),
    );
    b.field("eth.src", "Source", FieldValue::Str(src.clone()), src.clone());
    b.field("eth.addr", "Destination", FieldValue::Str(dst.clone()), dst);
    b.field("eth.addr", "Source", FieldValue::Str(src.clone()), src);
    b.field(
        "eth.type",
        "Type",
        FieldValue::Str(type_disp.clone()),
        type_disp,
    );

    next_layer(ctx, frame, off + ETH_HDR_LEN, ethertype, b, 0);
    // Only applies when no inner dissector set an Info column summary.
    b.set_info_if_empty("Ethernet II");
}

/// Dissect one 802.1Q tag: 2-byte TCI (PCP/DEI/VID) followed by the inner EtherType.
fn dissect_vlan(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder, vlan_depth: usize) {
    let n = frame.len();
    if off + VLAN_TAG_LEN > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "802.1Q VLAN tag truncated: need 4 bytes at offset {}, have {}",
                off,
                n.saturating_sub(off)
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    let b0 = frame[off];
    let b1 = frame[off + 1];
    let priority = ((b0 >> 5) & 0x7) as u64;
    let dei = ((b0 >> 4) & 0x1) as u64;
    let id = ((((b0 & 0x0f) as u16) << 8) | b1 as u16) as u64;
    let inner = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
    let inner_disp = hex_ethertype(inner);

    b.layer("vlan", "802.1Q Virtual LAN", off, off + VLAN_TAG_LEN);
    b.field("vlan.id", "VLAN ID", FieldValue::U64(id), id.to_string());
    b.field(
        "vlan.priority",
        "Priority",
        FieldValue::U64(priority),
        priority.to_string(),
    );
    b.field("vlan.dei", "Drop Eligible Indicator", FieldValue::U64(dei), dei.to_string());
    b.field(
        "vlan.inner_type",
        "Type",
        FieldValue::Str(inner_disp.clone()),
        inner_disp,
    );

    next_layer(ctx, frame, off + VLAN_TAG_LEN, inner, b, vlan_depth);
}
