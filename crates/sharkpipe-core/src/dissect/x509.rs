//! Minimal zero-dependency X.509 certificate parser (DER) for TLS certificate fields.
//!
//! Parses the first certificate of a TLS Certificate handshake message and extracts
//! subject (formatted DN + CN), issuer DN, subjectAltName dNSName entries and the
//! validity period. Reusable by other protocol modules (DTLS/QUIC).

/// Parsed subset of an X.509 certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertInfo {
    /// First commonName (CN) value from the subject, if present.
    pub subject_cn: Option<String>,
    /// Formatted subject distinguished name, e.g. `C=US, O=Example Org, CN=example.com`.
    pub subject: String,
    /// Formatted issuer distinguished name.
    pub issuer: String,
    /// subjectAltName dNSName entries.
    pub san: Vec<String>,
    /// notBefore, ISO 8601 UTC e.g. `2026-12-18T15:16:23Z`.
    pub not_before: String,
    /// notAfter, ISO 8601 UTC.
    pub not_after: String,
}

/// Read one DER TLV at `pos`: returns (tag, value, next_pos). Definite lengths only.
fn read_tlv(data: &[u8], pos: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *data.get(pos)?;
    let len_byte = *data.get(pos + 1)?;
    let (len, hdr) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | *data.get(pos + 2 + i)? as usize;
        }
        (l, 2 + n)
    };
    let start = pos + hdr;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, &data[start..end], end))
}

fn decode_oid(v: &[u8]) -> String {
    let mut subids: Vec<u64> = Vec::new();
    let mut cur: u64 = 0;
    let mut in_progress = false;
    for &b in v {
        cur = (cur << 7) | (b & 0x7f) as u64;
        in_progress = true;
        if b & 0x80 == 0 {
            subids.push(cur);
            cur = 0;
            in_progress = false;
        }
    }
    if in_progress || subids.is_empty() {
        return String::new();
    }
    let first = subids[0];
    let (a, b) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut parts = vec![a.to_string(), b.to_string()];
    for s in &subids[1..] {
        parts.push(s.to_string());
    }
    parts.join(".")
}

fn decode_bmp(v: &[u8]) -> String {
    let mut units = Vec::with_capacity(v.len() / 2);
    let mut i = 0;
    while i + 1 < v.len() {
        units.push(u16::from_be_bytes([v[i], v[i + 1]]));
        i += 2;
    }
    String::from_utf16_lossy(&units)
}

fn oid_short_name(oid: &str) -> &str {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.5" => "serialNumber",
        "1.2.840.113549.1.9.1" => "emailAddress",
        other => other,
    }
}

/// Parse a Name (SEQUENCE OF SET OF SEQUENCE { OID, value }) into a formatted DN.
fn parse_name(v: &[u8], cn: &mut Option<String>) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut pos = 0usize;
    while pos < v.len() {
        let Some((tag, set_body, next)) = read_tlv(v, pos) else {
            break;
        };
        pos = next;
        if tag != 0x31 {
            continue;
        }
        let mut sp = 0usize;
        while sp < set_body.len() {
            let Some((t2, seq_body, n2)) = read_tlv(set_body, sp) else {
                break;
            };
            sp = n2;
            if t2 != 0x30 {
                continue;
            }
            let Some((t3, oid_v, o3)) = read_tlv(seq_body, 0) else {
                continue;
            };
            if t3 != 0x06 {
                continue;
            }
            let Some((t4, val_v, _)) = read_tlv(seq_body, o3) else {
                continue;
            };
            let oid = decode_oid(oid_v);
            let text = match t4 {
                0x1e => decode_bmp(val_v),
                _ => String::from_utf8_lossy(val_v).into_owned(),
            };
            if oid == "2.5.4.3" && cn.is_none() {
                *cn = Some(text.clone());
            }
            parts.push(format!("{}={}", oid_short_name(&oid), text));
        }
    }
    parts.join(", ")
}

fn digits(b: &[u8], start: usize, n: usize) -> Option<u32> {
    let sl = b.get(start..start + n)?;
    let mut v = 0u32;
    for &c in sl {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as u32;
    }
    Some(v)
}

fn format_time(tag: u8, v: &[u8]) -> Option<String> {
    match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ (or YYMMDDHHMMZ)
            if v.len() < 12 || *v.last()? != b'Z' {
                return None;
            }
            let yy = digits(v, 0, 2)?;
            let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
            let mo = digits(v, 2, 2)?;
            let d = digits(v, 4, 2)?;
            let h = digits(v, 6, 2)?;
            let mi = digits(v, 8, 2)?;
            let se = if v.len() >= 13 { digits(v, 10, 2)? } else { 0 };
            Some(format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                year, mo, d, h, mi, se
            ))
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            if v.len() < 14 || *v.last()? != b'Z' {
                return None;
            }
            let year = digits(v, 0, 4)?;
            let mo = digits(v, 4, 2)?;
            let d = digits(v, 6, 2)?;
            let h = digits(v, 8, 2)?;
            let mi = digits(v, 10, 2)?;
            let se = digits(v, 12, 2)?;
            Some(format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                year, mo, d, h, mi, se
            ))
        }
        _ => None,
    }
}

fn parse_extensions(exts: &[u8], info: &mut CertInfo) {
    let mut pos = 0usize;
    while pos < exts.len() {
        let Some((t, body, next)) = read_tlv(exts, pos) else {
            break;
        };
        pos = next;
        if t != 0x30 {
            continue;
        }
        let Some((t_oid, oid_v, p_after_oid)) = read_tlv(body, 0) else {
            continue;
        };
        if t_oid != 0x06 {
            continue;
        }
        // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN OPTIONAL, extnValue OCTET STRING }
        let mut p = p_after_oid;
        let mut val: Option<&[u8]> = None;
        while p < body.len() {
            let Some((tt, vv, np)) = read_tlv(body, p) else {
                break;
            };
            p = np;
            if tt == 0x01 {
                continue; // critical BOOLEAN
            }
            if tt == 0x04 {
                val = Some(vv);
            }
            break;
        }
        let Some(val) = val else {
            continue;
        };
        if decode_oid(oid_v) == "2.5.29.17" {
            // subjectAltName: GeneralNames SEQUENCE OF GeneralName
            if let Some((0x30, gns, _)) = read_tlv(val, 0) {
                let mut gp = 0usize;
                while gp < gns.len() {
                    let Some((gt, gv, gn)) = read_tlv(gns, gp) else {
                        break;
                    };
                    gp = gn;
                    if gt == 0x82 {
                        // [2] dNSName IMPLICIT IA5String
                        info.san.push(String::from_utf8_lossy(gv).into_owned());
                    }
                }
            }
        }
    }
}

/// Parse a DER-encoded X.509 certificate. Returns None if the structure is malformed.
pub fn parse_certificate(der: &[u8]) -> Option<CertInfo> {
    let (tag, cert_body, _) = read_tlv(der, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, tbs, _) = read_tlv(cert_body, 0)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut pos = 0usize;
    let mut info = CertInfo::default();

    // optional [0] EXPLICIT version
    let (t0, _v0, p0) = read_tlv(tbs, pos)?;
    if t0 == 0xA0 {
        pos = p0;
    }
    // serialNumber INTEGER
    let (ts, _vs, ps) = read_tlv(tbs, pos)?;
    if ts != 0x02 {
        return None;
    }
    pos = ps;
    // signature AlgorithmIdentifier SEQUENCE
    let (tsig, _vsig, psig) = read_tlv(tbs, pos)?;
    if tsig != 0x30 {
        return None;
    }
    pos = psig;
    // issuer Name SEQUENCE
    let (ti, vi, pi) = read_tlv(tbs, pos)?;
    if ti != 0x30 {
        return None;
    }
    pos = pi;
    let mut issuer_cn = None;
    info.issuer = parse_name(vi, &mut issuer_cn);
    // validity SEQUENCE { notBefore Time, notAfter Time }
    let (tv, vv, pv) = read_tlv(tbs, pos)?;
    if tv != 0x30 {
        return None;
    }
    pos = pv;
    let (tnb, vnb, pnb) = read_tlv(vv, 0)?;
    let (tna, vna, _) = read_tlv(vv, pnb)?;
    info.not_before = format_time(tnb, vnb)?;
    info.not_after = format_time(tna, vna)?;
    // subject Name SEQUENCE
    let (tsu, vsu, psu) = read_tlv(tbs, pos)?;
    if tsu != 0x30 {
        return None;
    }
    pos = psu;
    let mut cn = None;
    info.subject = parse_name(vsu, &mut cn);
    info.subject_cn = cn;
    // subjectPublicKeyInfo SEQUENCE
    let (tspki, _vspki, pspki) = read_tlv(tbs, pos)?;
    if tspki != 0x30 {
        return None;
    }
    pos = pspki;
    // optional fields: [1] issuerUniqueID, [2] subjectUniqueID, [3] extensions
    while pos < tbs.len() {
        let Some((t, v, next)) = read_tlv(tbs, pos) else {
            break;
        };
        pos = next;
        if t == 0xA3 {
            if let Some((0x30, exts, _)) = read_tlv(v, 0) {
                parse_extensions(exts, &mut info);
            }
        }
    }
    Some(info)
}

/// Extract the first DER certificate from a TLS Certificate handshake message body.
/// Handles both TLS <= 1.2 (`certificate_list` only) and TLS 1.3
/// (`certificate_request_context` + `certificate_list`).
pub fn first_certificate_from_tls_message(body: &[u8]) -> Option<&[u8]> {
    let u24 = |b: &[u8]| -> usize { ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize };
    // TLS <= 1.2: u24 list_len + (u24 cert_len + DER)*
    if body.len() >= 3 {
        let total = u24(&body[0..3]);
        if total == body.len() - 3 && body.len() >= 6 {
            let clen = u24(&body[3..6]);
            if 6usize.checked_add(clen).map(|e| e <= body.len()).unwrap_or(false) {
                return Some(&body[6..6 + clen]);
            }
        }
    }
    // TLS 1.3: u8 context_len + context + u24 list_len + (u24 cert_len + DER)*
    if !body.is_empty() {
        let ctx = body[0] as usize;
        let list_start = 1usize.checked_add(ctx)?;
        let list_hdr = list_start.checked_add(3)?;
        if list_hdr <= body.len() {
            let total = u24(&body[list_start..list_hdr]);
            if total == body.len() - list_hdr && body.len() >= list_hdr + 3 {
                let clen = u24(&body[list_hdr..list_hdr + 3]);
                let cert_start = list_hdr + 3;
                if cert_start
                    .checked_add(clen)
                    .map(|e| e <= body.len())
                    .unwrap_or(false)
                {
                    return Some(&body[cert_start..cert_start + clen]);
                }
            }
        }
    }
    None
}
