use super::{data, Ctx, PacketBuilder};
use crate::types::{FieldValue, Severity};
use md5::{Digest, Md5};

const MAX_RECORD_LEN: usize = 18432;

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    let e = o.checked_add(2)?;
    d.get(o..e)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
}

fn hex_u16(v: u16) -> String {
    format!("0x{:04x}", v)
}

fn is_grease(v: u16) -> bool {
    let hi = (v >> 8) as u8;
    let lo = (v & 0xff) as u8;
    hi == lo && (lo & 0x0f) == 0x0a
}

fn md5_hex(s: &str) -> String {
    let digest = Md5::digest(s.as_bytes());
    crate::bytes::hex(&digest[..])
}

fn handshake_type_name(t: u8) -> String {
    match t {
        0 => "Hello Request".to_string(),
        1 => "Client Hello".to_string(),
        2 => "Server Hello".to_string(),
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

fn content_type_name(t: u8) -> String {
    match t {
        20 => "Change Cipher Spec".to_string(),
        21 => "Alert".to_string(),
        22 => "Handshake".to_string(),
        23 => "Application Data".to_string(),
        other => format!("Type {}", other),
    }
}

fn set_info_best(info: &mut Option<(u8, String)>, prio: u8, s: String) {
    match info {
        Some((p, _)) if *p <= prio => {}
        _ => *info = Some((prio, s)),
    }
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

fn add_string_field(b: &mut PacketBuilder, name: &str, label: &str, value: String) {
    b.field(name, label, FieldValue::Str(value.clone()), value);
}

/// Parse a ClientHello body. Returns the info string candidate on success.
fn parse_client_hello(body: &[u8], b: &mut PacketBuilder) -> Option<String> {
    // legacy_version(2) + random(32)
    if body.len() < 34 {
        return None;
    }
    let legacy_version = u16_at(body, 0)?;
    let mut pos = 34usize;

    let sid_len = *body.get(pos)? as usize;
    pos += 1;
    if pos + sid_len > body.len() {
        return None;
    }
    pos += sid_len;

    let cs_len = u16_at(body, pos)? as usize;
    pos += 2;
    if pos + cs_len > body.len() || cs_len % 2 != 0 {
        return None;
    }
    let ciphers: Vec<u16> = body[pos..pos + cs_len]
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    pos += cs_len;

    let comp_len = *body.get(pos)? as usize;
    pos += 1;
    if pos + comp_len > body.len() {
        return None;
    }
    pos += comp_len;

    let mut ext_types: Vec<u16> = Vec::new();
    let mut groups: Vec<u16> = Vec::new();
    let mut point_formats: Vec<u8> = Vec::new();
    let mut supported_versions: Vec<u16> = Vec::new();
    let mut sni: Option<String> = None;
    let mut alpn: Vec<String> = Vec::new();

    if pos + 2 <= body.len() {
        let ext_total = u16_at(body, pos)? as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(body.len());
        while pos + 4 <= ext_end {
            let etype = u16_at(body, pos)?;
            let elen = u16_at(body, pos + 2)? as usize;
            pos += 4;
            if pos + elen > ext_end {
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
                0x002b => {
                    if let Some(&list_len) = edata.first() {
                        let vend = (1 + list_len as usize).min(edata.len());
                        let mut q = 1;
                        while q + 2 <= vend {
                            if let Some(v) = u16_at(edata, q) {
                                supported_versions.push(v);
                            }
                            q += 2;
                        }
                    }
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

    add_string_field(b, "tls.handshake.version", "Version", hex_u16(legacy_version));

    if let Some(ref s) = sni {
        add_string_field(b, "tls.handshake.extensions_server_name", "Server Name", s.clone());
    }
    if !alpn.is_empty() {
        add_string_field(
            b,
            "tls.handshake.alpn.protocols",
            "ALPN protocols",
            alpn.join(","),
        );
    }
    if !supported_versions.is_empty() {
        add_string_field(
            b,
            "tls.handshake.supported_versions",
            "Supported versions",
            supported_versions
                .iter()
                .map(|v| hex_u16(*v))
                .collect::<Vec<_>>()
                .join(","),
        );
    }

    // JA3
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
        legacy_version,
        join_dec(&ciphers_f),
        join_dec(&exts_f),
        join_dec(&groups_f),
        join_dec(&pf_f)
    );
    let ja3 = md5_hex(&ja3_str);
    add_string_field(b, "tls.handshake.ja3", "JA3 Fingerprint", ja3);

    Some(match sni {
        Some(s) => format!("Client Hello (SNI={})", s),
        None => "Client Hello".to_string(),
    })
}

/// Parse a ServerHello body. Returns true on success.
fn parse_server_hello(body: &[u8], b: &mut PacketBuilder) -> bool {
    // legacy_version(2) + random(32) + session_id_len(1)
    if body.len() < 35 {
        return false;
    }
    let legacy_version = match u16_at(body, 0) {
        Some(v) => v,
        None => return false,
    };
    let mut pos = 34usize;
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len + 3 > body.len() {
        return false;
    }
    pos += sid_len;
    // cipher(2) + compression(1)
    pos += 3;

    let mut version: Option<u16> = None;
    let mut alpn: Vec<String> = Vec::new();
    let mut sni: Option<String> = None;

    if pos + 2 <= body.len() {
        let ext_total = u16_at(body, pos).unwrap_or(0) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(body.len());
        while pos + 4 <= ext_end {
            let etype = match u16_at(body, pos) {
                Some(v) => v,
                None => break,
            };
            let elen = match u16_at(body, pos + 2) {
                Some(v) => v as usize,
                None => break,
            };
            pos += 4;
            if pos + elen > ext_end {
                break;
            }
            let edata = &body[pos..pos + elen];
            match etype {
                0x002b => {
                    if edata.len() >= 2 {
                        version = u16_at(edata, 0);
                    }
                }
                0x0010 => {
                    alpn = parse_alpn_list(edata);
                }
                0x0000 => {
                    if sni.is_none() {
                        sni = parse_sni_list(edata);
                    }
                }
                _ => {}
            }
            pos += elen;
        }
    }

    let v = version.unwrap_or(legacy_version);
    add_string_field(b, "tls.handshake.version", "Version", hex_u16(v));
    if let Some(ref s) = sni {
        add_string_field(b, "tls.handshake.extensions_server_name", "Server Name", s.clone());
    }
    if !alpn.is_empty() {
        add_string_field(
            b,
            "tls.handshake.alpn.protocols",
            "ALPN protocols",
            alpn.join(","),
        );
    }
    true
}

fn process_handshake(rec: &[u8], b: &mut PacketBuilder, info: &mut Option<(u8, String)>) {
    let mut pos = 0usize;
    while pos + 4 <= rec.len() {
        let htype = rec[pos];
        let hlen =
            ((rec[pos + 1] as usize) << 16) | ((rec[pos + 2] as usize) << 8) | rec[pos + 3] as usize;
        let body_start = pos + 4;
        b.field(
            "tls.handshake.type",
            "Handshake Type",
            FieldValue::U64(htype as u64),
            handshake_type_name(htype),
        );
        let body_end = match body_start.checked_add(hlen) {
            Some(e) if e <= rec.len() => e,
            _ => {
                b.expert(Severity::Note, "Malformed", "TLS handshake message truncated");
                return;
            }
        };
        let body = &rec[body_start..body_end];
        match htype {
            1 => match parse_client_hello(body, b) {
                Some(inf) => set_info_best(info, 0, inf),
                None => set_info_best(info, 1, format!("Handshake [type {}]", htype)),
            },
            2 => {
                if parse_server_hello(body, b) {
                    set_info_best(info, 0, "Server Hello".to_string());
                } else {
                    set_info_best(info, 1, format!("Handshake [type {}]", htype));
                }
            }
            _ => set_info_best(info, 1, format!("Handshake [type {}]", htype)),
        }
        pos = body_end;
    }
    if pos < rec.len() && rec.len() - pos > 0 && rec.len() - pos < 4 {
        b.expert(Severity::Note, "Malformed", "TLS handshake message truncated");
    }
}

pub fn dissect(
    ctx: &mut Ctx,
    frame: &[u8],
    off: usize,
    b: &mut PacketBuilder,
    stream: u32,
    dir_is_b2a: bool,
) {
    let end = frame.len();
    if off >= end {
        data::dissect(ctx, frame, off, b);
        return;
    }

    b.layer("tls", "Transport Layer Security", off, end);

    let key = (stream, dir_is_b2a as u8);
    let mut work: Vec<u8> = ctx.state.tls_buffers.remove(&key).unwrap_or_default();
    work.extend_from_slice(&frame[off..end]);

    let mut consumed = 0usize;
    let mut malformed = false;
    let mut info: Option<(u8, String)> = None;

    loop {
        let avail = &work[consumed..];
        if avail.len() < 5 {
            break;
        }
        let ctype = avail[0];
        let ver = u16::from_be_bytes([avail[1], avail[2]]);
        let len = u16::from_be_bytes([avail[3], avail[4]]) as usize;
        if len > MAX_RECORD_LEN {
            b.expert(
                Severity::Note,
                "Malformed",
                "TLS record length exceeds maximum (18432)",
            );
            malformed = true;
            consumed = work.len();
            break;
        }
        if avail.len() < 5 + len {
            break;
        }
        let rec = &avail[5..5 + len];

        b.field(
            "tls.record.content_type",
            "Content Type",
            FieldValue::U64(ctype as u64),
            content_type_name(ctype),
        );
        add_string_field(b, "tls.record.version", "Version", hex_u16(ver));
        b.field(
            "tls.record.length",
            "Length",
            FieldValue::U64(len as u64),
            len.to_string(),
        );

        match ctype {
            22 => process_handshake(rec, b, &mut info),
            23 => {
                b.field(
                    "tls.app_data.len",
                    "Application Data Length",
                    FieldValue::U64(len as u64),
                    len.to_string(),
                );
                set_info_best(&mut info, 2, "Application Data".to_string());
            }
            21 => set_info_best(&mut info, 3, "Alert".to_string()),
            20 => set_info_best(&mut info, 4, "Change Cipher Spec".to_string()),
            other => set_info_best(&mut info, 5, format!("TLS ({})", other)),
        }

        consumed += 5 + len;
    }

    if malformed {
        work.clear();
    } else {
        work.drain(..consumed);
    }
    if !work.is_empty() {
        if !malformed {
            b.expert(
                Severity::Note,
                "Protocol",
                "TLS record incomplete, buffered for next segment",
            );
        }
        ctx.state.tls_buffers.insert(key, work);
    }

    b.set_info(info.map(|(_, s)| s).unwrap_or_else(|| "TLS".to_string()));
}
