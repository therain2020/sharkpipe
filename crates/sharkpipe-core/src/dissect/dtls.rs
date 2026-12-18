//! DTLS dissection (M12b / M29). Parses DTLS record headers (13 bytes: content
//! type, version, epoch, 6-byte sequence number, length) and, for Handshake
//! records, the DTLS handshake header (12 bytes: type, u24 length, message_seq,
//! u24 fragment_offset, u24 fragment_length). ClientHello yields SNI, ALPN and
//! a JA3 fingerprint with the same formula as TLS over TCP.
//!
//! Fragmented handshake messages are reassembled across records/packets per
//! flow (src/dst IP + ports + message_seq), stored in `DissectorState.ext`
//! (`"dtls"`), with bounded memory (16 concurrent messages, 16 KiB each).

use super::{data, Ctx, PacketBuilder};
use crate::bytes::hex;
use crate::types::{FieldValue, Severity};
use md5::{Digest, Md5};
use std::collections::BTreeMap;

const RECORD_HDR_LEN: usize = 13;
const HANDSHAKE_HDR_LEN: usize = 12;

/// Bounded reassembly limits.
const MAX_REASM_MSGS: usize = 16;
const MAX_REASM_MSG_LEN: usize = 16 * 1024;

/// Flow identity used to key reassembly state. IP addresses are prefixed with
/// a version tag (4 = IPv4, 6 = IPv6) so the two cannot collide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FlowBase {
    src: [u8; 17],
    dst: [u8; 17],
    sport: u16,
    dport: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ReasmKey {
    src: [u8; 17],
    dst: [u8; 17],
    sport: u16,
    dport: u16,
    msg_seq: u16,
}

struct FragBuf {
    htype: u8,
    total_len: usize,
    buf: Vec<u8>,
    ranges: Vec<(usize, usize)>,
    last_used: u64,
}

/// Per-capture DTLS reassembly state, stored in `DissectorState.ext` under `"dtls"`.
#[derive(Default)]
pub(crate) struct DtlsState {
    msgs: BTreeMap<ReasmKey, FragBuf>,
    clock: u64,
}

enum PushResult {
    Complete(Vec<u8>),
    Pending,
    Invalid,
}

fn push_fragment(
    st: &mut DtlsState,
    key: ReasmKey,
    htype: u8,
    total_len: usize,
    frag_off: usize,
    data: &[u8],
) -> PushResult {
    if total_len > MAX_REASM_MSG_LEN || data.len() > MAX_REASM_MSG_LEN {
        return PushResult::Invalid;
    }
    let Some(end) = frag_off.checked_add(data.len()) else {
        return PushResult::Invalid;
    };
    if end > total_len {
        return PushResult::Invalid;
    }

    // Restart if an existing entry has inconsistent framing metadata.
    if let Some(existing) = st.msgs.get(&key) {
        if existing.htype != htype || existing.total_len != total_len {
            st.msgs.remove(&key);
        }
    }
    st.clock = st.clock.wrapping_add(1);
    let clock = st.clock;
    if !st.msgs.contains_key(&key) {
        if st.msgs.len() >= MAX_REASM_MSGS {
            // Deterministic eviction: least-recently-used, ties broken by key order.
            let mut victim: Option<(u64, ReasmKey)> = None;
            for (k, v) in st.msgs.iter() {
                match victim {
                    Some((t, _)) if t <= v.last_used => {}
                    _ => victim = Some((v.last_used, *k)),
                }
            }
            if let Some((_, k)) = victim {
                st.msgs.remove(&k);
            }
        }
        st.msgs.insert(
            key,
            FragBuf {
                htype,
                total_len,
                buf: vec![0u8; total_len],
                ranges: Vec::new(),
                last_used: clock,
            },
        );
    }

    let complete = {
        let entry = st.msgs.get_mut(&key).expect("inserted above");
        entry.last_used = clock;
        if !data.is_empty() {
            entry.buf[frag_off..end].copy_from_slice(data);
            entry.ranges.push((frag_off, end));
            entry.ranges.sort_unstable();
            let mut merged: Vec<(usize, usize)> = Vec::with_capacity(entry.ranges.len());
            for &(s, e) in &entry.ranges {
                if let Some(last) = merged.last_mut() {
                    if s <= last.1 {
                        if e > last.1 {
                            last.1 = e;
                        }
                        continue;
                    }
                }
                merged.push((s, e));
            }
            entry.ranges = merged;
        }
        if total_len == 0 {
            true
        } else {
            entry.ranges.len() == 1 && entry.ranges[0].0 == 0 && entry.ranges[0].1 == total_len
        }
    };
    if complete {
        let done = st.msgs.remove(&key).expect("entry present");
        PushResult::Complete(done.buf)
    } else {
        PushResult::Pending
    }
}

fn norm_v4_tagged(ip: [u8; 4]) -> [u8; 17] {
    let mut out = [0u8; 17];
    out[0] = 4;
    out[1..5].copy_from_slice(&ip);
    out
}

fn norm_v6_tagged(ip: &[u8]) -> [u8; 17] {
    let mut out = [0u8; 17];
    out[0] = 6;
    // ip is always 16 bytes at this call site.
    out[1..].copy_from_slice(&ip[..16]);
    out
}

/// Parse the IPv4/IPv6 header at `l3` (after Ethernet/raw link framing) to get
/// source/destination addresses. Returns None if it doesn't look like a direct
/// IPv4/IPv6+UDP header pair.
fn parse_l3_addrs(frame: &[u8], l3: usize, ethertype: u16) -> Option<([u8; 17], [u8; 17])> {
    match ethertype {
        0x0800 => {
            let hdr = frame.get(l3..)?;
            if hdr.len() < 20 || hdr[0] >> 4 != 4 {
                return None;
            }
            let ihl = (hdr[0] & 0x0f) as usize * 4;
            if ihl < 20 || hdr.len() < ihl || hdr[9] != 17 {
                return None;
            }
            Some((norm_v4_tagged([hdr[12], hdr[13], hdr[14], hdr[15]]), norm_v4_tagged([hdr[16], hdr[17], hdr[18], hdr[19]])))
        }
        0x86dd => {
            let hdr = frame.get(l3..)?;
            if hdr.len() < 40 || hdr[0] >> 4 != 6 {
                return None;
            }
            // Only direct UDP (no extension headers).
            if hdr[6] != 17 {
                return None;
            }
            Some((norm_v6_tagged(&hdr[8..24]), norm_v6_tagged(&hdr[24..40])))
        }
        _ => None,
    }
}

/// Best-effort flow endpoints for the DTLS payload at `off` inside `frame`
/// (which starts at the link layer when dissected through eth/ip/udp, or at the
/// DTLS payload itself for direct unit-test calls). The UDP ports sit in the
/// 8-byte UDP header immediately before `off`.
fn frame_endpoints(frame: &[u8], off: usize) -> FlowBase {
    let (sport, dport) = if off >= 8 && off <= frame.len() {
        (
            u16::from_be_bytes([frame[off - 8], frame[off - 7]]),
            u16::from_be_bytes([frame[off - 6], frame[off - 5]]),
        )
    } else {
        (0, 0)
    };
    let mut addrs: Option<([u8; 17], [u8; 17])> = None;
    if frame.len() >= 14 {
        let etype = u16::from_be_bytes([frame[12], frame[13]]);
        if etype == 0x8100 && frame.len() >= 18 {
            let inner = u16::from_be_bytes([frame[16], frame[17]]);
            addrs = parse_l3_addrs(frame, 18, inner);
        }
        if addrs.is_none() {
            addrs = parse_l3_addrs(frame, 14, etype);
        }
    }
    if addrs.is_none() && !frame.is_empty() {
        match frame[0] >> 4 {
            4 => addrs = parse_l3_addrs(frame, 0, 0x0800),
            6 => addrs = parse_l3_addrs(frame, 0, 0x86dd),
            _ => {}
        }
    }
    let (src, dst) = addrs.unwrap_or(([0u8; 17], [0u8; 17]));
    FlowBase {
        src,
        dst,
        sport,
        dport,
    }
}

fn content_type_name(t: u8) -> &'static str {
    match t {
        20 => "Change Cipher Spec",
        21 => "Alert",
        22 => "Handshake",
        23 => "Application Data",
        _ => "Unknown",
    }
}

fn handshake_type_name(t: u8) -> String {
    match t {
        0 => "Hello Request".to_string(),
        1 => "Client Hello".to_string(),
        2 => "Server Hello".to_string(),
        3 => "Hello Verify Request".to_string(),
        4 => "New Session Ticket".to_string(),
        5 => "End of Early Data".to_string(),
        8 => "Encrypted Extensions".to_string(),
        11 => "Certificate".to_string(),
        12 => "Server Key Exchange".to_string(),
        13 => "Certificate Request".to_string(),
        14 => "Server Hello Done".to_string(),
        15 => "Certificate Verify".to_string(),
        16 => "Client Key Exchange".to_string(),
        20 => "Finished".to_string(),
        24 => "Key Update".to_string(),
        other => format!("Handshake [type {}]", other),
    }
}

fn is_grease(v: u16) -> bool {
    let hi = (v >> 8) as u8;
    let lo = (v & 0xff) as u8;
    hi == lo && (lo & 0x0f) == 0x0a
}

fn md5_hex(s: &str) -> String {
    let digest = Md5::digest(s.as_bytes());
    hex(&digest[..])
}

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    let e = o.checked_add(2)?;
    d.get(o..e)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
}

fn u24_at(d: &[u8], o: usize) -> Option<usize> {
    let e = o.checked_add(3)?;
    let s = d.get(o..e)?;
    Some(((s[0] as usize) << 16) | ((s[1] as usize) << 8) | (s[2] as usize))
}

fn parse_alpn_list(edata: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if edata.len() < 2 {
        return out;
    }
    let list_len = u16_at(edata, 0).unwrap_or(0) as usize;
    let lend = (2 + list_len).min(edata.len());
    let mut q = 2;
    while q + 1 <= lend {
        let plen = edata[q] as usize;
        q += 1;
        if q + plen > lend {
            break;
        }
        out.push(String::from_utf8_lossy(&edata[q..q + plen]).into_owned());
        q += plen;
    }
    out
}

fn parse_sni_list(edata: &[u8]) -> Option<String> {
    if edata.len() < 2 {
        return None;
    }
    let list_len = u16_at(edata, 0)? as usize;
    let lend = (2 + list_len).min(edata.len());
    let mut q = 2;
    while q + 3 <= lend {
        let ntype = edata[q];
        let nlen = u16_at(edata, q + 1)? as usize;
        q += 3;
        if q + nlen > lend {
            break;
        }
        if ntype == 0 {
            return Some(String::from_utf8_lossy(&edata[q..q + nlen]).into_owned());
        }
        q += nlen;
    }
    None
}

struct DtlsClientHello {
    sni: Option<String>,
    alpn: Vec<String>,
    ja3: String,
}

/// Parse a DTLS ClientHello body (RFC 6347): version, random(32), session_id,
/// cookie, cipher_suites, compression_methods, extensions.
fn parse_client_hello(body: &[u8]) -> Option<DtlsClientHello> {
    if body.len() < 34 {
        return None;
    }
    let client_version = u16_at(body, 0)?;
    // random = body[2..34], not emitted (catalog has no dtls random field).
    let mut pos = 34usize;

    // session_id<0..32>
    let sid_len = *body.get(pos)? as usize;
    pos += 1;
    if pos.checked_add(sid_len)? > body.len() {
        return None;
    }
    pos += sid_len;

    // cookie<0..2^8-1> (DTLS-specific)
    let cookie_len = *body.get(pos)? as usize;
    pos += 1;
    if pos.checked_add(cookie_len)? > body.len() {
        return None;
    }
    pos += cookie_len;

    // cipher_suites<2..2^16-2>
    let cs_len = u16_at(body, pos)? as usize;
    pos += 2;
    if pos.checked_add(cs_len)? > body.len() || cs_len % 2 != 0 {
        return None;
    }
    let ciphers: Vec<u16> = body[pos..pos + cs_len]
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    pos += cs_len;

    // compression_methods<1..2^8-1>
    let comp_len = *body.get(pos)? as usize;
    pos += 1;
    if pos.checked_add(comp_len)? > body.len() {
        return None;
    }
    pos += comp_len;

    let mut ext_types: Vec<u16> = Vec::new();
    let mut groups: Vec<u16> = Vec::new();
    let mut point_formats: Vec<u8> = Vec::new();
    let mut sni: Option<String> = None;
    let mut alpn: Vec<String> = Vec::new();

    if pos + 2 <= body.len() {
        let ext_total = u16_at(body, pos)? as usize;
        pos += 2;
        let ext_end = pos.saturating_add(ext_total).min(body.len());
        while pos + 4 <= ext_end {
            let etype = u16_at(body, pos)?;
            let elen = u16_at(body, pos + 2)? as usize;
            pos += 4;
            if pos.checked_add(elen)? > ext_end {
                break;
            }
            let edata = &body[pos..pos + elen];
            ext_types.push(etype);
            match etype {
                0x0000 => {
                    if sni.is_none() {
                        sni = parse_sni_list(edata);
                    }
                }
                0x0010 => {
                    alpn = parse_alpn_list(edata);
                }
                0x000a => {
                    if edata.len() >= 2 {
                        let list_len = u16_at(edata, 0).unwrap_or(0) as usize;
                        let lend = (2 + list_len).min(edata.len());
                        let mut q = 2;
                        while q + 2 <= lend {
                            if let Some(v) = u16_at(edata, q) {
                                groups.push(v);
                            }
                            q += 2;
                        }
                    }
                }
                0x000b => {
                    if let Some(&list_len) = edata.first() {
                        let lend = (1 + list_len as usize).min(edata.len());
                        point_formats.extend_from_slice(&edata[1..lend]);
                    }
                }
                _ => {}
            }
            pos += elen;
        }
    }

    // JA3: same formula as tls.rs (version, ciphers, extensions, groups, EC point
    // formats — decimal, '-' and ',' separated, GREASE filtered, md5 hex).
    let join_dec = |vals: &[u16]| -> String {
        vals.iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("-")
    };
    let ciphers_f: Vec<u16> = ciphers.iter().copied().filter(|c| !is_grease(*c)).collect();
    let exts_f: Vec<u16> = ext_types
        .iter()
        .copied()
        .filter(|e| !is_grease(*e))
        .collect();
    let groups_f: Vec<u16> = groups.iter().copied().filter(|g| !is_grease(*g)).collect();
    let pf_f: Vec<u16> = point_formats
        .iter()
        .map(|p| *p as u16)
        .filter(|p| !is_grease(*p))
        .collect();
    let ja3_str = format!(
        "{},{},{},{},{}",
        client_version,
        join_dec(&ciphers_f),
        join_dec(&exts_f),
        join_dec(&groups_f),
        join_dec(&pf_f)
    );
    let ja3 = md5_hex(&ja3_str);

    Some(DtlsClientHello { sni, alpn, ja3 })
}

/// Heuristic: DTLS record header starts with a valid content type (20..=23)
/// and a DTLS version (0xFEFF DTLS 1.0, 0xFEFD DTLS 1.2, 0xFEFC DTLS 1.3).
pub fn looks_like(p: &[u8]) -> bool {
    p.len() >= 3
        && matches!(p[0], 20..=23)
        && p[1] == 0xFE
        && matches!(p[2], 0xFC | 0xFD | 0xFF)
}

fn set_info_best(info: &mut Option<(u8, String)>, prio: u8, s: String) {
    match info {
        Some((p, _)) if *p <= prio => {}
        _ => *info = Some((prio, s)),
    }
}

/// Emit SNI/ALPN/JA3 fields and info for a complete ClientHello body.
fn emit_client_hello(
    body: &[u8],
    b: &mut PacketBuilder,
    info: &mut Option<(u8, String)>,
) {
    if let Some(ch) = parse_client_hello(body) {
        if let Some(ref s) = ch.sni {
            b.field(
                "dtls.handshake.extensions_server_name",
                "Server Name",
                FieldValue::Str(s.clone()),
                s.clone(),
            );
        }
        if !ch.alpn.is_empty() {
            let joined = ch.alpn.join(",");
            b.field(
                "dtls.handshake.extensions_alpn_str",
                "ALPN protocols",
                FieldValue::Str(joined.clone()),
                joined,
            );
        }
        b.field(
            "dtls.handshake.ja3",
            "JA3 Fingerprint",
            FieldValue::Str(ch.ja3.clone()),
            ch.ja3.clone(),
        );
        let inf = match &ch.sni {
            Some(s) => format!("Client Hello (SNI={})", s),
            None => "Client Hello".to_string(),
        };
        set_info_best(info, 0, inf);
    } else {
        b.expert(
            Severity::Note,
            "Malformed",
            "DTLS ClientHello truncated/malformed",
        );
        set_info_best(info, 1, "Client Hello".to_string());
    }
}

/// Handle a complete (reassembled or unfragmented) handshake message body.
fn handle_complete_message(
    htype: u8,
    body: &[u8],
    b: &mut PacketBuilder,
    info: &mut Option<(u8, String)>,
) {
    match htype {
        1 => emit_client_hello(body, b, info),
        2 => set_info_best(info, 0, "Server Hello".to_string()),
        other => set_info_best(info, 1, handshake_type_name(other)),
    }
}

fn process_handshake(
    rec: &[u8],
    b: &mut PacketBuilder,
    info: &mut Option<(u8, String)>,
    st: &mut DtlsState,
    base: FlowBase,
) {
    let mut pos = 0usize;
    while pos < rec.len() {
        if pos + HANDSHAKE_HDR_LEN > rec.len() {
            b.expert(
                Severity::Note,
                "Malformed",
                "DTLS handshake message header truncated",
            );
            return;
        }
        let htype = rec[pos];
        let hlen = match u24_at(rec, pos + 1) {
            Some(v) => v,
            None => return,
        };
        let msg_seq = u16_at(rec, pos + 4).unwrap_or(0);
        let frag_off = match u24_at(rec, pos + 6) {
            Some(v) => v,
            None => return,
        };
        let frag_len = match u24_at(rec, pos + 9) {
            Some(v) => v,
            None => return,
        };
        let body_start = pos + HANDSHAKE_HDR_LEN;
        let body_end = match body_start.checked_add(frag_len) {
            Some(e) if e <= rec.len() => e,
            _ => {
                b.field(
                    "dtls.handshake.type",
                    "Handshake Type",
                    FieldValue::U64(htype as u64),
                    handshake_type_name(htype),
                );
                b.expert(
                    Severity::Note,
                    "Malformed",
                    "DTLS handshake fragment truncated",
                );
                return;
            }
        };
        let body = &rec[body_start..body_end];
        b.field(
            "dtls.handshake.type",
            "Handshake Type",
            FieldValue::U64(htype as u64),
            handshake_type_name(htype),
        );
        if frag_off == 0 && frag_len == hlen {
            // Unfragmented message: original direct-parse behavior.
            handle_complete_message(htype, body, b, info);
        } else {
            let key = ReasmKey {
                src: base.src,
                dst: base.dst,
                sport: base.sport,
                dport: base.dport,
                msg_seq,
            };
            match push_fragment(st, key, htype, hlen, frag_off, body) {
                PushResult::Complete(msg) => {
                    handle_complete_message(htype, &msg, b, info);
                }
                PushResult::Pending => {
                    if htype == 1 {
                        b.expert(
                            Severity::Note,
                            "Protocol",
                            "DTLS ClientHello fragmented; not reassembled",
                        );
                        set_info_best(info, 1, "Client Hello (fragmented)".to_string());
                    } else {
                        b.expert(
                            Severity::Note,
                            "Protocol",
                            "DTLS handshake fragmented; not reassembled",
                        );
                        set_info_best(info, 1, handshake_type_name(htype));
                    }
                }
                PushResult::Invalid => {
                    if htype == 1 {
                        b.expert(
                            Severity::Note,
                            "Malformed",
                            "DTLS ClientHello fragment invalid",
                        );
                        set_info_best(info, 1, "Client Hello (fragmented)".to_string());
                    } else {
                        b.expert(
                            Severity::Note,
                            "Malformed",
                            "DTLS handshake fragment invalid",
                        );
                        set_info_best(info, 1, handshake_type_name(htype));
                    }
                }
            }
        }
        pos = body_end;
    }
}

fn fallback(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder, msg: &str) {
    data::dissect(ctx, frame, off, b);
    b.expert(Severity::Note, "Malformed", msg);
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let p = &frame[off..end];
    if p.len() < RECORD_HDR_LEN || !looks_like(p) {
        fallback(ctx, frame, off, b, "DTLS record header truncated/malformed");
        return;
    }
    // Validate that the first record fits in the datagram before emitting a layer.
    let first_len = u16::from_be_bytes([p[11], p[12]]) as usize;
    match RECORD_HDR_LEN.checked_add(first_len) {
        Some(e) if e <= p.len() => {}
        _ => {
            fallback(ctx, frame, off, b, "DTLS record truncated");
            return;
        }
    }

    b.layer(
        "dtls",
        "Datagram Transport Layer Security",
        off,
        end,
    );

    let base = frame_endpoints(frame, off);
    // Per-capture DTLS reassembly state lives in DissectorState.ext.
    let st: &mut DtlsState = ctx.state.ext.get_or_default_mut::<DtlsState>("dtls");
    let mut pos = 0usize;
    let mut info: Option<(u8, String)> = None;
    while pos < p.len() {
        if pos + RECORD_HDR_LEN > p.len() {
            b.expert(
                Severity::Note,
                "Malformed",
                "DTLS trailing bytes after last record",
            );
            break;
        }
        let ctype = p[pos];
        let ver_hi = p[pos + 1];
        let ver_lo = p[pos + 2];
        if !matches!(ctype, 20..=23)
            || ver_hi != 0xFE
            || !matches!(ver_lo, 0xFC | 0xFD | 0xFF)
        {
            b.expert(Severity::Note, "Malformed", "DTLS record header invalid");
            break;
        }
        let ver = u16::from_be_bytes([ver_hi, ver_lo]);
        let len = u16::from_be_bytes([p[pos + 11], p[pos + 12]]) as usize;
        let rec_start = pos + RECORD_HDR_LEN;
        let rec_end = match rec_start.checked_add(len) {
            Some(e) if e <= p.len() => e,
            _ => {
                b.expert(Severity::Note, "Malformed", "DTLS record truncated");
                break;
            }
        };
        let ver_str = format!("0x{:04x}", ver);
        b.field(
            "dtls.record.content_type",
            "Content Type",
            FieldValue::U64(ctype as u64),
            content_type_name(ctype),
        );
        b.field(
            "dtls.record.version",
            "Version",
            FieldValue::Str(ver_str.clone()),
            ver_str,
        );
        let payload = &p[rec_start..rec_end];
        match ctype {
            22 => process_handshake(payload, b, &mut info, st, base),
            23 => set_info_best(&mut info, 2, "Application Data".to_string()),
            21 => set_info_best(&mut info, 3, "Alert".to_string()),
            20 => set_info_best(&mut info, 4, "Change Cipher Spec".to_string()),
            _ => {}
        }
        pos = rec_end;
    }

    b.set_info(info.map(|(_, s)| s).unwrap_or_else(|| "DTLS".to_string()));
}
