use super::{data, Ctx, PacketBuilder};
use crate::bytes::{be_u32, ipv4_str, mac_str};
use crate::types::{FieldValue, Severity};

fn msg_type_name(t: u8) -> &'static str {
    match t {
        1 => "Discover",
        2 => "Offer",
        3 => "Request",
        4 => "Decline",
        5 => "ACK",
        6 => "NAK",
        7 => "Release",
        8 => "Inform",
        _ => "Unknown",
    }
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    // 236-byte BOOTP header + 4-byte magic cookie
    if off >= end || end - off < 240 {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let p = &frame[off..end];

    b.layer("dhcp", "Dynamic Host Configuration Protocol", off, end);

    let op = p[0];
    let xid = be_u32(&p[4..8]).unwrap_or(0);
    let ciaddr = ipv4_str(&p[12..16]);
    let yiaddr = ipv4_str(&p[16..20]);
    let siaddr = ipv4_str(&p[20..24]);
    let mac = mac_str(&p[28..34]);

    b.field(
        "dhcp.hw.mac_addr",
        "Client MAC address",
        FieldValue::Str(mac.clone()),
        mac,
    );
    b.field(
        "dhcp.ip.client",
        "Client IP address",
        FieldValue::Str(ciaddr.clone()),
        ciaddr,
    );
    b.field(
        "dhcp.ip.your",
        "Your (client) IP address",
        FieldValue::Str(yiaddr.clone()),
        yiaddr,
    );
    b.field(
        "dhcp.ip.server",
        "Next server IP address",
        FieldValue::Str(siaddr.clone()),
        siaddr,
    );

    if &p[236..240] != [0x63, 0x82, 0x53, 0x63] {
        b.expert(Severity::Note, "Malformed", "DHCP magic cookie missing");
    }

    let mut msg_type: Option<u8> = None;
    let mut pos: usize = 240;
    let mut truncated = false;
    while pos < p.len() {
        let code = p[pos];
        if code == 0 {
            pos += 1;
            continue;
        }
        if code == 255 {
            break;
        }
        if pos + 2 > p.len() {
            truncated = true;
            break;
        }
        let opt_len = p[pos + 1] as usize;
        let data_start = pos + 2;
        let data_end = match data_start.checked_add(opt_len) {
            Some(e) if e <= p.len() => e,
            _ => {
                truncated = true;
                break;
            }
        };
        let d = &p[data_start..data_end];
        match code {
            12 => {
                let s = String::from_utf8_lossy(d).trim_end_matches('\0').to_string();
                b.field(
                    "dhcp.option.hostname",
                    "Host Name",
                    FieldValue::Str(s.clone()),
                    s,
                );
            }
            50 => {
                if d.len() == 4 {
                    let s = ipv4_str(d);
                    b.field(
                        "dhcp.option.requested_ip_address",
                        "Requested IP Address",
                        FieldValue::Str(s.clone()),
                        s,
                    );
                }
            }
            51 => {
                if d.len() == 4 {
                    let lease = be_u32(d).unwrap_or(0);
                    b.field(
                        "dhcp.option.lease_time",
                        "IP Address Lease Time",
                        FieldValue::U64(lease as u64),
                        lease.to_string(),
                    );
                }
            }
            53 => {
                if let Some(&t) = d.first() {
                    msg_type = Some(t);
                    b.field(
                        "dhcp.option.dhcp",
                        "DHCP Message Type",
                        FieldValue::U64(t as u64),
                        msg_type_name(t),
                    );
                }
            }
            54 => {
                if d.len() == 4 {
                    let s = ipv4_str(d);
                    b.field(
                        "dhcp.option.dhcp_server_id",
                        "DHCP Server Identifier",
                        FieldValue::Str(s.clone()),
                        s,
                    );
                }
            }
            _ => {}
        }
        pos = data_end;
    }

    if truncated {
        b.expert(Severity::Note, "Malformed", "DHCP options truncated");
    }

    let info = match msg_type {
        Some(t) => format!("DHCP {} - Transaction ID 0x{:08x}", msg_type_name(t), xid),
        None => match op {
            1 => format!("DHCP Request - Transaction ID 0x{:08x}", xid),
            _ => format!("DHCP Reply - Transaction ID 0x{:08x}", xid),
        },
    };
    b.set_info(info);
}
