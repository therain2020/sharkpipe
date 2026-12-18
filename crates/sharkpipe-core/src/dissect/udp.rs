//! UDP dissection (header, checksum verification, flow tracking, app dispatch).

use super::tcp::valid_transport_checksum;
use super::{
    data, dhcp, dhcpv6, dns, dtls, kerberos, ntp, quic, radius, rtp, sip, snmp, wireguard, Ctx,
    PacketBuilder,
};
use crate::flow::{Endpoint, IpAddrKey};
use crate::types::{FieldValue, Severity};

const UDP_HDR_LEN: usize = 8;

fn endpoint(ip: IpAddrKey, port: u16) -> Endpoint {
    match ip {
        IpAddrKey::V4(a) => Endpoint::v4(a, port),
        IpAddrKey::V6(a) => Endpoint::v6(a, port),
    }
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
    if off + UDP_HDR_LEN > n {
        b.expert(
            Severity::Error,
            "Malformed",
            &format!(
                "UDP header truncated: need 8 bytes at offset {}, have {}",
                off,
                n - off
            ),
        );
        data::dissect(ctx, frame, off, b);
        return;
    }

    let srcport = u16::from_be_bytes([frame[off], frame[off + 1]]);
    let dstport = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
    let length = u16::from_be_bytes([frame[off + 4], frame[off + 5]]);
    let checksum = u16::from_be_bytes([frame[off + 6], frame[off + 7]]);

    // udp.length counts the 8-byte header; clamp bogus values to what is captured.
    let udp_len = if (length as usize) >= UDP_HDR_LEN && off + length as usize <= n {
        length as usize
    } else {
        n - off
    };
    let datagram_end = off + udp_len;
    let sub = &frame[..datagram_end];
    let payload_off = off + UDP_HDR_LEN;
    let payload = &sub[payload_off..datagram_end];

    // Checksum field == 0 means "not computed" (IPv4 option / offload) → unverified.
    let (ck_status, ck_disp) = if checksum == 0 {
        (2u64, "Unverified")
    } else if valid_transport_checksum(src_ip, dst_ip, 17, &sub[off..datagram_end]) {
        (1u64, "Good")
    } else {
        (0u64, "Bad")
    };

    let outcome = ctx.state.flows.register_udp(
        ctx.frame_number,
        ctx.ts,
        endpoint(src_ip, srcport),
        endpoint(dst_ip, dstport),
        payload,
        ctx.frame_len,
    );

    let ck_disp_str = format!("0x{:04x}", checksum);
    b.layer("udp", "User Datagram Protocol", off, off + UDP_HDR_LEN);
    b.field(
        "udp.srcport",
        "Source Port",
        FieldValue::U64(srcport as u64),
        srcport.to_string(),
    );
    b.field(
        "udp.dstport",
        "Destination Port",
        FieldValue::U64(dstport as u64),
        dstport.to_string(),
    );
    b.field(
        "udp.port",
        "Source Port",
        FieldValue::U64(srcport as u64),
        srcport.to_string(),
    );
    b.field(
        "udp.port",
        "Destination Port",
        FieldValue::U64(dstport as u64),
        dstport.to_string(),
    );
    b.field(
        "udp.length",
        "Length",
        FieldValue::U64(length as u64),
        length.to_string(),
    );
    b.field(
        "udp.checksum",
        "Checksum",
        FieldValue::Str(ck_disp_str.clone()),
        ck_disp_str,
    );
    b.field(
        "udp.checksum.status",
        "Checksum Status",
        FieldValue::U64(ck_status),
        ck_disp,
    );
    b.field(
        "udp.stream",
        "Stream index",
        FieldValue::U64(outcome.stream as u64),
        outcome.stream.to_string(),
    );

    if ck_status == 0 {
        b.expert(Severity::Warn, "Checksum", "Bad UDP checksum");
    }
    b.set_info_if_empty(format!(
        "{} → {} Len={}",
        srcport,
        dstport,
        payload.len()
    ));

    if payload.is_empty() {
        return;
    }

    let is_port = |ports: &[u16]| ports.contains(&srcport) || ports.contains(&dstport);
    if is_port(&[53, 5353]) {
        dns::dissect(ctx, sub, payload_off, b);
    } else if is_port(&[67, 68]) {
        dhcp::dissect(ctx, sub, payload_off, b);
    } else if is_port(&[123]) {
        ntp::dissect(ctx, sub, payload_off, b);
    } else if is_port(&[443, 8443]) || quic::looks_like(payload) {
        quic::dissect(ctx, sub, payload_off, b);
    } else if is_port(&[1812, 1813, 1645, 1646, 3799]) {
        radius::dissect(ctx, sub, payload_off, b);
    } else if is_port(&[161, 162]) {
        snmp::dissect(ctx, sub, payload_off, b);
    } else if is_port(&[546, 547]) {
        dhcpv6::dissect(ctx, sub, payload_off, b);
    } else if is_port(&[5060]) {
        sip::dissect(ctx, sub, payload_off, b);
    } else if is_port(&[88]) {
        kerberos::dissect(ctx, sub, payload_off, b);
    } else if wireguard::looks_like(payload) {
        wireguard::dissect(ctx, sub, payload_off, b);
    } else if dtls::looks_like(payload) {
        dtls::dissect(ctx, sub, payload_off, b);
    } else if rtp::looks_like(srcport, dstport, payload) {
        rtp::dissect(ctx, sub, payload_off, b);
    } else {
        data::dissect(ctx, sub, payload_off, b);
    }
}
