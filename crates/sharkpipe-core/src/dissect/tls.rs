use super::{data, x509, Ctx, PacketBuilder};
use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};
use md5::{Digest, Md5};
use sharkpipe_tlsdecrypt::md5::hmac_md5;
use sharkpipe_tlsdecrypt::{hmac_sha1, AeadAlg, HashAlg, MacAlg, RsaPrivateKey};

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

struct ClientHelloInfo {
    legacy_version: u16,
    random: Vec<u8>,
    sni: Option<String>,
    alpn: Vec<String>,
    supported_versions: Vec<u16>,
    ciphers: Vec<u16>,
    ja3: String,
}

fn parse_client_hello_info(body: &[u8]) -> Option<ClientHelloInfo> {
    // legacy_version(2) + random(32)
    if body.len() < 34 {
        return None;
    }
    let legacy_version = u16_at(body, 0)?;
    let random = body[2..34].to_vec();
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

    Some(ClientHelloInfo {
        legacy_version,
        random,
        sni,
        alpn,
        supported_versions,
        ciphers,
        ja3,
    })
}

/// Parse a ClientHello body. Returns the info string candidate on success.
fn parse_client_hello(body: &[u8], b: &mut PacketBuilder) -> Option<String> {
    let info = parse_client_hello_info(body)?;
    add_string_field(
        b,
        "tls.handshake.version",
        "Version",
        hex_u16(info.legacy_version),
    );
    if let Some(ref s) = info.sni {
        add_string_field(b, "tls.handshake.extensions_server_name", "Server Name", s.clone());
    }
    if !info.alpn.is_empty() {
        add_string_field(
            b,
            "tls.handshake.alpn.protocols",
            "ALPN protocols",
            info.alpn.join(","),
        );
    }
    if !info.supported_versions.is_empty() {
        add_string_field(
            b,
            "tls.handshake.supported_versions",
            "Supported versions",
            info.supported_versions
                .iter()
                .map(|v| hex_u16(*v))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    add_string_field(b, "tls.handshake.ja3", "JA3 Fingerprint", info.ja3);

    Some(match info.sni {
        Some(s) => format!("Client Hello (SNI={})", s),
        None => "Client Hello".to_string(),
    })
}

struct ServerHelloInfo {
    random: Vec<u8>,
    cipher_suite: u16,
    chosen_version: u16,
    sni: Option<String>,
    alpn: Vec<String>,
}

fn parse_server_hello_info(body: &[u8]) -> Option<ServerHelloInfo> {
    // legacy_version(2) + random(32) + session_id_len(1)
    if body.len() < 35 {
        return None;
    }
    let legacy_version = u16_at(body, 0)?;
    let random = body[2..34].to_vec();
    let mut pos = 34usize;
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len + 3 > body.len() {
        return None;
    }
    pos += sid_len;
    // cipher(2) + compression(1)
    let cipher_suite = u16_at(body, pos)?;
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

    Some(ServerHelloInfo {
        random,
        cipher_suite,
        chosen_version: version.unwrap_or(legacy_version),
        sni,
        alpn,
    })
}

/// Parse a ServerHello body. Returns true on success.
fn parse_server_hello(body: &[u8], b: &mut PacketBuilder) -> bool {
    let Some(info) = parse_server_hello_info(body) else {
        return false;
    };
    add_string_field(
        b,
        "tls.handshake.version",
        "Version",
        hex_u16(info.chosen_version),
    );
    if let Some(ref s) = info.sni {
        add_string_field(b, "tls.handshake.extensions_server_name", "Server Name", s.clone());
    }
    if !info.alpn.is_empty() {
        add_string_field(
            b,
            "tls.handshake.alpn.protocols",
            "ALPN protocols",
            info.alpn.join(","),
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

// ---------- stream-level dissection (v0.2 M8b) ----------

pub struct TlsStreamOutcome {
    pub events: Vec<crate::stream::StreamEvent>,
    /// Decrypted application byte streams: (client→server, server→client).
    pub plaintext: Option<(crate::stream::ByteStream, crate::stream::ByteStream)>,
    pub alpn: Option<String>,
}

impl Default for TlsStreamOutcome {
    fn default() -> Self {
        TlsStreamOutcome {
            events: Vec::new(),
            plaintext: None,
            alpn: None,
        }
    }
}

struct Rec<'a> {
    ctype: u8,
    version: u16,
    length: usize,
    payload: &'a [u8],
    start: usize,
    frame: u32,
    ev: usize,
}

fn add_str_ev(ev: &mut StreamEvent, name: &str, label: &str, value: &str) {
    ev.field(name, label, FieldValue::Str(value.to_string()), value.to_string());
}

fn parse_records<'a>(bs: &'a ByteStream, events: &mut Vec<StreamEvent>) -> Vec<Rec<'a>> {
    let mut out = Vec::new();
    let bytes = &bs.bytes;
    let mut pos = 0usize;
    while pos < bytes.len() {
        if pos + 5 > bytes.len() {
            let frame = bs.completing_frame(bytes.len()).unwrap_or(0);
            let mut ev = StreamEvent::new(frame, "tls", "Transport Layer Security");
            ev.expert(Severity::Note, "Protocol", "TLS record incomplete");
            ev.set_info("TLS");
            events.push(ev);
            break;
        }
        let ctype = bytes[pos];
        let version = u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]);
        let len = u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]) as usize;
        if !(20..=23).contains(&ctype) {
            let frame = bs
                .completing_frame(pos + 5)
                .or_else(|| bs.frame_at(pos))
                .unwrap_or(0);
            let mut ev = StreamEvent::new(frame, "tls", "Transport Layer Security");
            ev.expert(
                Severity::Note,
                "Malformed",
                &format!("TLS record content type {} is not valid", ctype),
            );
            ev.set_info("TLS");
            events.push(ev);
            break;
        }
        if len > MAX_RECORD_LEN {
            let frame = bs
                .completing_frame(pos + 5)
                .or_else(|| bs.frame_at(pos))
                .unwrap_or(0);
            let mut ev = StreamEvent::new(frame, "tls", "Transport Layer Security");
            ev.expert(
                Severity::Note,
                "Malformed",
                "TLS record length exceeds maximum (18432)",
            );
            ev.set_info("TLS");
            events.push(ev);
            break;
        }
        let mut ev = StreamEvent::new(0, "tls", "Transport Layer Security");
        ev.field(
            "tls.record.content_type",
            "Content Type",
            FieldValue::U64(ctype as u64),
            content_type_name(ctype),
        );
        add_str_ev(&mut ev, "tls.record.version", "Version", &hex_u16(version));
        ev.field(
            "tls.record.length",
            "Length",
            FieldValue::U64(len as u64),
            len.to_string(),
        );
        if pos + 5 + len > bytes.len() {
            ev.frame = bs.completing_frame(bytes.len()).unwrap_or(0);
            ev.expert(Severity::Note, "Protocol", "TLS record incomplete");
            ev.set_info("TLS");
            events.push(ev);
            break;
        }
        let end = pos + 5 + len;
        let frame = bs
            .completing_frame(end)
            .or_else(|| bs.frame_at(pos))
            .unwrap_or(0);
        ev.frame = frame;
        ev.set_info(match ctype {
            20 => "Change Cipher Spec",
            21 => "Alert",
            23 => "Application Data",
            _ => "TLS",
        });
        let ev_idx = events.len();
        events.push(ev);
        out.push(Rec {
            ctype,
            version,
            length: len,
            payload: &bytes[pos + 5..end],
            start: pos,
            frame,
            ev: ev_idx,
        });
        pos = end;
    }
    out
}

struct HsStream {
    buf: Vec<u8>,
    /// (hs_start, hs_end, stream offset of corresponding record payload start)
    map: Vec<(usize, usize, usize)>,
}

impl HsStream {
    fn new() -> Self {
        HsStream {
            buf: Vec::new(),
            map: Vec::new(),
        }
    }

    fn push(&mut self, rec_payload_start: usize, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let s = self.buf.len();
        self.buf.extend_from_slice(data);
        self.map.push((s, self.buf.len(), rec_payload_start));
    }

    fn stream_offset(&self, hs_off: usize) -> Option<usize> {
        for (s, e, so) in &self.map {
            if hs_off >= *s && hs_off < *e {
                return Some(so + (hs_off - *s));
            }
        }
        None
    }
}

/// Concatenate plaintext handshake record payloads (before any ChangeCipherSpec).
fn collect_plain_handshake(recs: &[Rec]) -> HsStream {
    let mut hs = HsStream::new();
    for r in recs {
        match r.ctype {
            22 => hs.push(r.start + 5, r.payload),
            20 => break,
            _ => {}
        }
    }
    hs
}

fn hs_frame(hs: &HsStream, bs: &ByteStream, hs_off: usize) -> u32 {
    match hs.stream_offset(hs_off).and_then(|so| bs.frame_at(so)) {
        Some(f) => f,
        None => bs.completing_frame(bs.len()).unwrap_or(0),
    }
}

struct PlainHsResult {
    client_hello: Option<ClientHelloInfo>,
    /// (info, stream offset after the ServerHello record end, completing frame)
    server_hello: Option<(ServerHelloInfo, usize, u32)>,
    /// Body of the client's ClientKeyExchange handshake message (RSA kx), if any.
    client_key_exchange: Option<Vec<u8>>,
}

/// Emit certificate fields (`tls.handshake.cert_*`) from a TLS Certificate handshake
/// message body (first certificate) onto `ev`.
fn emit_certificate_fields(ev: &mut StreamEvent, body: &[u8]) {
    let Some(der) = x509::first_certificate_from_tls_message(body) else {
        return;
    };
    let Some(ci) = x509::parse_certificate(der) else {
        return;
    };
    if let Some(cn) = ci.subject_cn.as_deref() {
        add_str_ev(ev, "tls.handshake.cert_subject", "Certificate Subject", cn);
    } else if !ci.subject.is_empty() {
        add_str_ev(ev, "tls.handshake.cert_subject", "Certificate Subject", &ci.subject);
    }
    if !ci.san.is_empty() {
        add_str_ev(
            ev,
            "tls.handshake.cert_san",
            "Certificate SAN",
            &ci.san.join(","),
        );
    }
    if !ci.issuer.is_empty() {
        add_str_ev(ev, "tls.handshake.cert_issuer", "Certificate Issuer", &ci.issuer);
    }
    if !ci.not_before.is_empty() {
        add_str_ev(
            ev,
            "tls.handshake.cert_not_before",
            "Certificate Not Before",
            &ci.not_before,
        );
    }
    if !ci.not_after.is_empty() {
        add_str_ev(
            ev,
            "tls.handshake.cert_not_after",
            "Certificate Not After",
            &ci.not_after,
        );
    }
}

fn emit_client_hello_fields(ev: &mut StreamEvent, info: &ClientHelloInfo) {
    add_str_ev(
        ev,
        "tls.handshake.version",
        "Version",
        &hex_u16(info.legacy_version),
    );
    add_str_ev(
        ev,
        "tls.handshake.random",
        "Random",
        &crate::bytes::hex(&info.random),
    );
    if let Some(ref s) = info.sni {
        add_str_ev(ev, "tls.handshake.extensions_server_name", "Server Name", s);
    }
    if !info.alpn.is_empty() {
        add_str_ev(
            ev,
            "tls.handshake.alpn.protocols",
            "ALPN protocols",
            &info.alpn.join(","),
        );
    }
    if !info.supported_versions.is_empty() {
        let v = info
            .supported_versions
            .iter()
            .map(|v| hex_u16(*v))
            .collect::<Vec<_>>()
            .join(",");
        add_str_ev(ev, "tls.handshake.supported_versions", "Supported versions", &v);
    }
    for c in &info.ciphers {
        let h = hex_u16(*c);
        ev.field(
            "tls.handshake.ciphersuite",
            "Cipher Suite",
            FieldValue::Str(h.clone()),
            h,
        );
    }
    add_str_ev(ev, "tls.handshake.ja3", "JA3 Fingerprint", &info.ja3);
}

fn emit_server_hello_fields(ev: &mut StreamEvent, info: &ServerHelloInfo) {
    add_str_ev(
        ev,
        "tls.handshake.version",
        "Version",
        &hex_u16(info.chosen_version),
    );
    add_str_ev(
        ev,
        "tls.handshake.random",
        "Random",
        &crate::bytes::hex(&info.random),
    );
    let cs = hex_u16(info.cipher_suite);
    ev.field(
        "tls.handshake.ciphersuite",
        "Cipher Suite",
        FieldValue::Str(cs.clone()),
        cs,
    );
    if let Some(ref s) = info.sni {
        add_str_ev(ev, "tls.handshake.extensions_server_name", "Server Name", s);
    }
    if !info.alpn.is_empty() {
        add_str_ev(
            ev,
            "tls.handshake.alpn.protocols",
            "ALPN protocols",
            &info.alpn.join(","),
        );
    }
}

fn parse_ext_block(body: &[u8]) -> Option<(Option<String>, Vec<String>)> {
    let total = u16_at(body, 0)? as usize;
    let end = (2 + total).min(body.len());
    let mut pos = 2usize;
    let mut sni = None;
    let mut alpn = Vec::new();
    while pos + 4 <= end {
        let etype = u16_at(body, pos)?;
        let elen = u16_at(body, pos + 2)? as usize;
        pos += 4;
        if pos + elen > end {
            break;
        }
        let edata = &body[pos..pos + elen];
        match etype {
            0x0000 => {
                if sni.is_none() {
                    sni = parse_sni_list(edata);
                }
            }
            0x0010 => alpn = parse_alpn_list(edata),
            _ => {}
        }
        pos += elen;
    }
    Some((sni, alpn))
}

fn parse_plain_handshake(
    hs: &HsStream,
    bs: &ByteStream,
    events: &mut Vec<StreamEvent>,
) -> PlainHsResult {
    let mut res = PlainHsResult {
        client_hello: None,
        server_hello: None,
        client_key_exchange: None,
    };
    let buf = &hs.buf;
    let mut pos = 0usize;
    while pos < buf.len() {
        if pos + 4 > buf.len() {
            let frame = hs_frame(hs, bs, buf.len() - 1);
            let mut ev = StreamEvent::new(frame, "tls", "Transport Layer Security");
            ev.expert(Severity::Note, "Malformed", "TLS handshake message truncated");
            ev.set_info("TLS");
            events.push(ev);
            break;
        }
        let htype = buf[pos];
        let hlen = ((buf[pos + 1] as usize) << 16)
            | ((buf[pos + 2] as usize) << 8)
            | buf[pos + 3] as usize;
        let body_start = pos + 4;
        let Some(body_end) = body_start.checked_add(hlen) else {
            break;
        };
        if body_end > buf.len() {
            let frame = hs_frame(hs, bs, buf.len() - 1);
            let mut ev = StreamEvent::new(frame, "tls", "Transport Layer Security");
            ev.field(
                "tls.handshake.type",
                "Handshake Type",
                FieldValue::U64(htype as u64),
                handshake_type_name(htype),
            );
            ev.expert(Severity::Note, "Malformed", "TLS handshake message truncated");
            ev.set_info(handshake_type_name(htype));
            events.push(ev);
            break;
        }
        let frame = hs_frame(hs, bs, body_end - 1);
        let body = &buf[body_start..body_end];
        let mut ev = StreamEvent::new(frame, "tls", "Transport Layer Security");
        ev.field(
            "tls.handshake.type",
            "Handshake Type",
            FieldValue::U64(htype as u64),
            handshake_type_name(htype),
        );
        match htype {
            1 => {
                if let Some(info) = parse_client_hello_info(body) {
                    emit_client_hello_fields(&mut ev, &info);
                    ev.set_info(match &info.sni {
                        Some(s) => format!("Client Hello (SNI={})", s),
                        None => "Client Hello".to_string(),
                    });
                    if res.client_hello.is_none() {
                        res.client_hello = Some(info);
                    }
                } else {
                    ev.set_info("Client Hello");
                }
            }
            2 => {
                if let Some(info) = parse_server_hello_info(body) {
                    emit_server_hello_fields(&mut ev, &info);
                    ev.set_info("Server Hello");
                    if res.server_hello.is_none() {
                        let end_so = hs
                            .stream_offset(body_end - 1)
                            .map(|o| o + 1)
                            .unwrap_or(0);
                        res.server_hello = Some((info, end_so, frame));
                    }
                } else {
                    ev.set_info("Server Hello");
                }
            }
            11 => {
                emit_certificate_fields(&mut ev, body);
                ev.set_info("Certificate");
            }
            16 => {
                if res.client_key_exchange.is_none() {
                    res.client_key_exchange = Some(body.to_vec());
                }
                ev.set_info(handshake_type_name(htype));
            }
            _ => ev.set_info(handshake_type_name(htype)),
        }
        events.push(ev);
        pos = body_end;
    }
    res
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyExchange {
    /// ECDHE/DHE-style: master secret only from keylog.
    Other,
    /// RSA key encapsulation: master secret derivable from the RSA private key.
    Rsa,
}

#[derive(Debug, Clone, Copy)]
enum SuiteMode {
    Aead(AeadAlg),
    Cbc { key_len: usize, mac: MacAlg },
}

#[derive(Debug, Clone, Copy)]
struct SuiteInfo {
    /// PRF hash (TLS 1.2 default SHA-256; SHA-384 for SHA384 suites).
    prf: HashAlg,
    kx: KeyExchange,
    mode: SuiteMode,
}

fn suite_info(suite: u16) -> Option<SuiteInfo> {
    let a = |prf, kx, alg| Some(SuiteInfo { prf, kx, mode: SuiteMode::Aead(alg) });
    let c = |prf, kx, key_len, mac| Some(SuiteInfo { prf, kx, mode: SuiteMode::Cbc { key_len, mac } });
    match suite {
        // TLS 1.3
        0x1301 => a(HashAlg::Sha256, KeyExchange::Other, AeadAlg::Aes128Gcm),
        0x1302 => a(HashAlg::Sha384, KeyExchange::Other, AeadAlg::Aes256Gcm),
        0x1303 => a(HashAlg::Sha256, KeyExchange::Other, AeadAlg::ChaCha20Poly1305),
        // TLS 1.2 AEAD
        0x009C => a(HashAlg::Sha256, KeyExchange::Rsa, AeadAlg::Aes128Gcm),
        0x009D => a(HashAlg::Sha384, KeyExchange::Rsa, AeadAlg::Aes256Gcm),
        0xC02B => a(HashAlg::Sha256, KeyExchange::Other, AeadAlg::Aes128Gcm),
        0xC02C => a(HashAlg::Sha384, KeyExchange::Other, AeadAlg::Aes256Gcm),
        0xC02F => a(HashAlg::Sha256, KeyExchange::Other, AeadAlg::Aes128Gcm),
        0xC030 => a(HashAlg::Sha384, KeyExchange::Other, AeadAlg::Aes256Gcm),
        0xCCA8 => a(HashAlg::Sha256, KeyExchange::Other, AeadAlg::ChaCha20Poly1305),
        0xCCA9 => a(HashAlg::Sha256, KeyExchange::Other, AeadAlg::ChaCha20Poly1305),
        // TLS 1.2 CBC, RSA key exchange
        0x002F => c(HashAlg::Sha256, KeyExchange::Rsa, 16, MacAlg::Sha1),
        0x0035 => c(HashAlg::Sha256, KeyExchange::Rsa, 32, MacAlg::Sha1),
        0x003C => c(HashAlg::Sha256, KeyExchange::Rsa, 16, MacAlg::Sha256),
        0x003D => c(HashAlg::Sha256, KeyExchange::Rsa, 32, MacAlg::Sha256),
        // TLS 1.2 CBC, ECDHE
        0xC013 => c(HashAlg::Sha256, KeyExchange::Other, 16, MacAlg::Sha1),
        0xC014 => c(HashAlg::Sha256, KeyExchange::Other, 32, MacAlg::Sha1),
        0xC023 => c(HashAlg::Sha256, KeyExchange::Other, 16, MacAlg::Sha256),
        0xC024 => c(HashAlg::Sha384, KeyExchange::Other, 32, MacAlg::Sha384),
        0xC027 => c(HashAlg::Sha256, KeyExchange::Other, 16, MacAlg::Sha256),
        0xC028 => c(HashAlg::Sha384, KeyExchange::Other, 32, MacAlg::Sha384),
        _ => None,
    }
}

/// AEAD-only suite lookup used by the TLS 1.3 path: (PRF hash, AEAD algorithm).
fn suite_spec(suite: u16) -> Option<(HashAlg, AeadAlg)> {
    let info = suite_info(suite)?;
    match info.mode {
        SuiteMode::Aead(alg) => Some((info.prf, alg)),
        SuiteMode::Cbc { .. } => None,
    }
}

/// Parse handshake messages from a decrypted inner-handshake buffer, emitting
/// `tls.handshake.type` fields on `ev`. Returns true if a Finished message was seen.
fn parse_inner_hs(buf: &mut Vec<u8>, ev: &mut StreamEvent, alpn: &mut Option<String>) -> bool {
    let mut finished = false;
    let mut pos = 0usize;
    while pos + 4 <= buf.len() {
        let htype = buf[pos];
        let hlen = ((buf[pos + 1] as usize) << 16)
            | ((buf[pos + 2] as usize) << 8)
            | buf[pos + 3] as usize;
        let body_start = pos + 4;
        let Some(body_end) = body_start.checked_add(hlen) else {
            break;
        };
        if body_end > buf.len() {
            break;
        }
        let body = &buf[body_start..body_end];
        ev.field(
            "tls.handshake.type",
            "Handshake Type",
            FieldValue::U64(htype as u64),
            handshake_type_name(htype),
        );
        match htype {
            8 => {
                if let Some((sni, al)) = parse_ext_block(body) {
                    if let Some(s) = sni {
                        add_str_ev(ev, "tls.handshake.extensions_server_name", "Server Name", &s);
                    }
                    if !al.is_empty() {
                        add_str_ev(
                            ev,
                            "tls.handshake.alpn.protocols",
                            "ALPN protocols",
                            &al.join(","),
                        );
                        if alpn.is_none() {
                            *alpn = Some(al[0].clone());
                        }
                    }
                }
            }
            11 => {
                emit_certificate_fields(ev, body);
            }
            20 => finished = true,
            _ => {}
        }
        pos = body_end;
    }
    if pos > 0 {
        buf.drain(..pos);
    }
    finished
}

#[allow(clippy::too_many_arguments)]
fn decrypt_tls13_dir(
    recs: &[Rec],
    start: usize,
    hs_secret: Option<&[u8]>,
    app_secret: Option<&[u8]>,
    suite: u16,
    events: &mut Vec<StreamEvent>,
    plain: &mut ByteStream,
    alpn: &mut Option<String>,
) {
    let (Some(hs_secret), Some(app_secret)) = (hs_secret, app_secret) else {
        return;
    };
    let Some((hash, alg)) = suite_spec(suite) else {
        return;
    };
    let hs_keys = sharkpipe_tlsdecrypt::tls13_key_iv(hash, hs_secret, alg.key_len());
    let Some((hash2, alg2)) = suite_spec(suite) else {
        return;
    };
    let app_keys = sharkpipe_tlsdecrypt::tls13_key_iv(hash2, app_secret, alg2.key_len());
    let mut in_app = false;
    let mut seq: u64 = 0;
    let mut inner_hs: Vec<u8> = Vec::new();
    for rec in recs {
        if rec.start < start || rec.ctype != 23 {
            continue;
        }
        let (key, iv) = if in_app {
            (&app_keys.0, &app_keys.1)
        } else {
            (&hs_keys.0, &hs_keys.1)
        };
        let mut nonce = *iv;
        let seq_be = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        let aad = [
            rec.ctype,
            (rec.version >> 8) as u8,
            rec.version as u8,
            (rec.length >> 8) as u8,
            rec.length as u8,
        ];
        let Some((_, open_alg)) = suite_spec(suite) else {
            return;
        };
        let opened = open_alg.open(key, &nonce, &aad, rec.payload);
        seq += 1;
        let Some(pt) = opened else {
            events[rec.ev].expert(
                Severity::Warn,
                "Decryption",
                "TLS record decryption failed",
            );
            continue;
        };
        let mut end = pt.len();
        while end > 0 && pt[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            continue;
        }
        let inner = pt[end - 1];
        let data = &pt[..end - 1];
        events[rec.ev].field(
            "tls.decrypted",
            "Decrypted",
            FieldValue::Bool(true),
            "true",
        );
        match inner {
            23 => {
                events[rec.ev].field(
                    "tls.app_data.len",
                    "Application Data Length",
                    FieldValue::U64(data.len() as u64),
                    data.len().to_string(),
                );
                plain.push(rec.frame, data);
            }
            22 => {
                inner_hs.extend_from_slice(data);
                let saw_fin = parse_inner_hs(&mut inner_hs, &mut events[rec.ev], alpn);
                if saw_fin {
                    in_app = true;
                    seq = 0;
                }
            }
            21 => {
                events[rec.ev].expert(Severity::Note, "Protocol", "TLS alert");
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decrypt_tls12_dir(
    recs: &[Rec],
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    hash: HashAlg,
    derive_alg: AeadAlg,
    is_client: bool,
    events: &mut Vec<StreamEvent>,
    plain: &mut ByteStream,
    alpn: &mut Option<String>,
) {
    let (key, iv) = sharkpipe_tlsdecrypt::derive_tls12_key_iv(
        hash,
        derive_alg,
        master_secret,
        client_random,
        server_random,
        is_client,
    );
    let mut ccs = false;
    let mut seq: u64 = 0;
    let mut inner_hs: Vec<u8> = Vec::new();
    for rec in recs {
        if !ccs {
            if rec.ctype == 20 {
                ccs = true;
            }
            continue;
        }
        if rec.ctype == 20 {
            continue;
        }
        if !matches!(rec.ctype, 21 | 22 | 23) {
            continue;
        }
        let payload = rec.payload;
        if payload.len() < 16 {
            events[rec.ev].expert(
                Severity::Warn,
                "Decryption",
                "TLS record decryption failed",
            );
            seq += 1;
            continue;
        }
        let (nonce, ct, pt_len) = if iv.len() == 4 {
            if payload.len() < 8 + 16 {
                events[rec.ev].expert(
                    Severity::Warn,
                    "Decryption",
                    "TLS record decryption failed",
                );
                seq += 1;
                continue;
            }
            let mut n = [0u8; 12];
            n[..4].copy_from_slice(&iv[..4]);
            n[4..].copy_from_slice(&payload[..8]);
            (n, &payload[8..], payload.len() - 8 - 16)
        } else if iv.len() == 12 {
            let mut n = [0u8; 12];
            n.copy_from_slice(&iv[..12]);
            let seq_be = seq.to_be_bytes();
            for i in 0..8 {
                n[4 + i] ^= seq_be[i];
            }
            (n, payload, payload.len() - 16)
        } else {
            return;
        };
        let mut aad = Vec::with_capacity(13);
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.push(rec.ctype);
        aad.push((rec.version >> 8) as u8);
        aad.push(rec.version as u8);
        aad.extend_from_slice(&(pt_len as u16).to_be_bytes());
        let open_alg = derive_alg;
        let opened = open_alg.open(&key, &nonce, &aad, ct);
        seq += 1;
        let Some(pt) = opened else {
            events[rec.ev].expert(
                Severity::Warn,
                "Decryption",
                "TLS record decryption failed",
            );
            continue;
        };
        events[rec.ev].field(
            "tls.decrypted",
            "Decrypted",
            FieldValue::Bool(true),
            "true",
        );
        match rec.ctype {
            23 => {
                events[rec.ev].field(
                    "tls.app_data.len",
                    "Application Data Length",
                    FieldValue::U64(pt.len() as u64),
                    pt.len().to_string(),
                );
                plain.push(rec.frame, &pt);
            }
            22 => {
                inner_hs.extend_from_slice(&pt);
                parse_inner_hs(&mut inner_hs, &mut events[rec.ev], alpn);
            }
            _ => {}
        }
    }
}

/// P_hash(secret, seed) with HMAC-MD5, for the TLS 1.0/1.1 PRF.
fn p_hash_md5(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 16);
    let mut a = hmac_md5(secret, seed).to_vec();
    while out.len() < len {
        let mut msg = Vec::with_capacity(a.len() + seed.len());
        msg.extend_from_slice(&a);
        msg.extend_from_slice(seed);
        out.extend_from_slice(&hmac_md5(secret, &msg));
        a = hmac_md5(secret, &a).to_vec();
    }
    out.truncate(len);
    out
}

/// P_hash(secret, seed) with HMAC-SHA1, for the TLS 1.0/1.1 PRF.
fn p_hash_sha1(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 20);
    let mut a = hmac_sha1(secret, seed);
    while out.len() < len {
        let mut msg = Vec::with_capacity(a.len() + seed.len());
        msg.extend_from_slice(&a);
        msg.extend_from_slice(seed);
        out.extend_from_slice(&hmac_sha1(secret, &msg));
        a = hmac_sha1(secret, &a);
    }
    out.truncate(len);
    out
}

/// TLS 1.0 / 1.1 PRF (RFC 2246 section 5): P_MD5(S1, ...) XOR P_SHA1(S2, ...),
/// where S1 is the first half of the secret and S2 the second half (overlapping
/// by one byte for odd lengths).
fn tls10_prf(secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);
    let half = (secret.len() + 1) / 2;
    let s1 = &secret[..half];
    let s2 = &secret[secret.len() - half..];
    let m = p_hash_md5(s1, &label_seed, len);
    let s = p_hash_sha1(s2, &label_seed, len);
    m.iter().zip(s.iter()).map(|(a, b)| a ^ b).collect()
}

/// TLS 1.0 key block (RFC 2246 section 6.3): includes fixed write IVs.
/// Returns (write_mac_key, write_key, write_iv).
#[allow(clippy::too_many_arguments)]
fn derive_tls10_cbc_keys(
    key_len: usize,
    mac_len: usize,
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    is_client: bool,
) -> (Vec<u8>, Vec<u8>, [u8; 16]) {
    let mut seed = Vec::with_capacity(server_random.len() + client_random.len());
    seed.extend_from_slice(server_random);
    seed.extend_from_slice(client_random);
    let kb = tls10_prf(
        master_secret,
        b"key expansion",
        &seed,
        2 * mac_len + 2 * key_len + 32,
    );
    // client_write_MAC_secret || server_write_MAC_secret ||
    // client_write_key || server_write_key ||
    // client_write_IV || server_write_IV
    let (mac_off, key_off, iv_off) = if is_client {
        (0, 2 * mac_len, 2 * mac_len + 2 * key_len)
    } else {
        (mac_len, 2 * mac_len + key_len, 2 * mac_len + 2 * key_len + 16)
    };
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&kb[iv_off..iv_off + 16]);
    (
        kb[mac_off..mac_off + mac_len].to_vec(),
        kb[key_off..key_off + key_len].to_vec(),
        iv,
    )
}

/// TLS 1.1 key block (RFC 4346 section 6.3): no fixed write IVs in the key
/// block (each record carries an explicit IV). Returns (write_mac_key, write_key).
#[allow(clippy::too_many_arguments)]
fn derive_tls11_cbc_keys(
    key_len: usize,
    mac_len: usize,
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    is_client: bool,
) -> (Vec<u8>, Vec<u8>) {
    let mut seed = Vec::with_capacity(server_random.len() + client_random.len());
    seed.extend_from_slice(server_random);
    seed.extend_from_slice(client_random);
    let kb = tls10_prf(
        master_secret,
        b"key expansion",
        &seed,
        2 * mac_len + 2 * key_len,
    );
    let (mac_off, key_off) = if is_client {
        (0, 2 * mac_len)
    } else {
        (mac_len, 2 * mac_len + key_len)
    };
    (
        kb[mac_off..mac_off + mac_len].to_vec(),
        kb[key_off..key_off + key_len].to_vec(),
    )
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

/// Decrypt one TLS 1.0 CBC record payload (implicit IV: `payload` is ciphertext
/// only; `iv` chains to the record's last ciphertext block for the next record).
/// Verifies padding and MAC; returns the plaintext fragment on success.
#[allow(clippy::too_many_arguments)]
fn tls10_cbc_decrypt(
    mac: MacAlg,
    mac_key: &[u8],
    key: &[u8],
    iv: &mut [u8; 16],
    seq: u64,
    ctype: u8,
    version: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.is_empty() || payload.len() % 16 != 0 {
        return None;
    }
    let mut pt = sharkpipe_tlsdecrypt::cbc::aes_cbc_decrypt(key, iv, payload)?;
    // Chain: next record's IV is this record's last ciphertext block.
    iv.copy_from_slice(&payload[payload.len() - 16..]);
    if pt.is_empty() {
        return None;
    }
    let pad = *pt.last().unwrap() as usize;
    if pad + 1 > pt.len() {
        return None;
    }
    let pad_start = pt.len() - (pad + 1);
    if pt[pad_start..].iter().any(|&b| b as usize != pad) {
        return None;
    }
    pt.truncate(pad_start);
    let mac_len = mac.len();
    if pt.len() < mac_len {
        return None;
    }
    let content_len = pt.len() - mac_len;
    let (content, given_mac) = pt.split_at(content_len);
    let expected = sharkpipe_tlsdecrypt::cbc::tls_cbc_mac(
        mac, mac_key, seq, ctype, version, content,
    );
    if !ct_eq(&expected, given_mac) {
        return None;
    }
    Some(content.to_vec())
}

/// Decrypt a CBC application/handshake stream direction with already-derived
/// write keys. TLS 1.1/1.2 use an explicit IV per record; TLS 1.0 chains the
/// implicit IV from the previous record's last ciphertext block.
#[allow(clippy::too_many_arguments)]
fn decrypt_cbc_dir_keys(
    recs: &[Rec],
    mac_key: &[u8],
    key: &[u8],
    mac: MacAlg,
    explicit_iv: bool,
    mut chain_iv: [u8; 16],
    events: &mut Vec<StreamEvent>,
    plain: &mut ByteStream,
    alpn: &mut Option<String>,
) {
    let mut ccs = false;
    let mut seq: u64 = 0;
    let mut inner_hs: Vec<u8> = Vec::new();
    for rec in recs {
        if !ccs {
            if rec.ctype == 20 {
                ccs = true;
            }
            continue;
        }
        if rec.ctype == 20 {
            continue;
        }
        if !matches!(rec.ctype, 21 | 22 | 23) {
            continue;
        }
        let opened = if explicit_iv {
            sharkpipe_tlsdecrypt::cbc::tls_cbc_decrypt(
                mac,
                mac_key,
                key,
                seq,
                rec.ctype,
                rec.version,
                rec.payload,
            )
        } else {
            tls10_cbc_decrypt(
                mac,
                mac_key,
                key,
                &mut chain_iv,
                seq,
                rec.ctype,
                rec.version,
                rec.payload,
            )
        };
        seq += 1;
        let Some(pt) = opened else {
            events[rec.ev].expert(
                Severity::Warn,
                "Decryption",
                "TLS record decryption failed",
            );
            continue;
        };
        events[rec.ev].field(
            "tls.decrypted",
            "Decrypted",
            FieldValue::Bool(true),
            "true",
        );
        match rec.ctype {
            23 => {
                events[rec.ev].field(
                    "tls.app_data.len",
                    "Application Data Length",
                    FieldValue::U64(pt.len() as u64),
                    pt.len().to_string(),
                );
                plain.push(rec.frame, &pt);
            }
            22 => {
                inner_hs.extend_from_slice(&pt);
                parse_inner_hs(&mut inner_hs, &mut events[rec.ev], alpn);
            }
            _ => {}
        }
    }
}

/// Decrypt a TLS 1.2 CBC application/handshake stream direction
/// (MAC-then-encrypt, explicit IV in each record).
#[allow(clippy::too_many_arguments)]
fn decrypt_tls12_cbc_dir(
    recs: &[Rec],
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    prf: HashAlg,
    key_len: usize,
    mac: MacAlg,
    is_client: bool,
    events: &mut Vec<StreamEvent>,
    plain: &mut ByteStream,
    alpn: &mut Option<String>,
) {
    let (mac_key, key) = sharkpipe_tlsdecrypt::derive_tls12_cbc_keys(
        prf,
        key_len,
        mac.len(),
        master_secret,
        client_random,
        server_random,
        is_client,
    );
    decrypt_cbc_dir_keys(
        recs,
        &mac_key,
        &key,
        mac,
        true,
        [0u8; 16],
        events,
        plain,
        alpn,
    );
}

/// Decrypt a TLS 1.0 (version 0x0301, implicit chained IV) or TLS 1.1
/// (version 0x0302, explicit IV) CBC stream direction. Both use the legacy
/// MD5/SHA1 PRF for key expansion.
#[allow(clippy::too_many_arguments)]
fn decrypt_legacy_cbc_dir(
    version: u16,
    recs: &[Rec],
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    key_len: usize,
    mac: MacAlg,
    is_client: bool,
    events: &mut Vec<StreamEvent>,
    plain: &mut ByteStream,
    alpn: &mut Option<String>,
) {
    if version == 0x0302 {
        let (mac_key, key) = derive_tls11_cbc_keys(
            key_len,
            mac.len(),
            master_secret,
            client_random,
            server_random,
            is_client,
        );
        decrypt_cbc_dir_keys(
            recs,
            &mac_key,
            &key,
            mac,
            true,
            [0u8; 16],
            events,
            plain,
            alpn,
        );
    } else {
        let (mac_key, key, iv) = derive_tls10_cbc_keys(
            key_len,
            mac.len(),
            master_secret,
            client_random,
            server_random,
            is_client,
        );
        decrypt_cbc_dir_keys(recs, &mac_key, &key, mac, false, iv, events, plain, alpn);
    }
}

/// Recover the master secret from an RSA-key-exchange ClientKeyExchange
/// message body using the server's RSA private key:
/// premaster = RSA_decrypt(body), master = PRF(premaster, "master secret", cr || sr).
fn rsa_master_secret(
    rsa: &RsaPrivateKey,
    cke_body: &[u8],
    prf: HashAlg,
    version: u16,
    client_random: &[u8],
    server_random: &[u8],
) -> Option<Vec<u8>> {
    let k = rsa.modulus_len();
    // TLS 1.1/1.2: body is exactly the RSA ciphertext (modulus length); TLS 1.0 (and
    // some test vectors) prefix a 2-byte length. Accept both.
    let ct: &[u8] = if cke_body.len() == k {
        cke_body
    } else if cke_body.len() > 2 {
        let l = u16::from_be_bytes([cke_body[0], cke_body[1]]) as usize;
        if l + 2 == cke_body.len() && l > 0 {
            &cke_body[2..]
        } else {
            return None;
        }
    } else {
        return None;
    };
    let premaster = rsa.decrypt_pkcs1_v15(ct)?;
    if premaster.len() != 48 {
        return None;
    }
    let mut seed = Vec::with_capacity(client_random.len() + server_random.len());
    seed.extend_from_slice(client_random);
    seed.extend_from_slice(server_random);
    // TLS 1.0/1.1 derive the master secret with the legacy MD5/SHA1 PRF.
    Some(if version >= 0x0303 {
        sharkpipe_tlsdecrypt::tls12_prf(prf, &premaster, b"master secret", &seed, 48)
    } else {
        tls10_prf(&premaster, b"master secret", &seed, 48)
    })
}

/// Stream-level TLS record/handshake dissection with optional keylog decryption.
pub fn dissect_stream(
    c2s: &ByteStream,
    s2c: &ByteStream,
    keylog: Option<&sharkpipe_tlsdecrypt::KeyLog>,
    stream: u32,
) -> TlsStreamOutcome {
    let _ = stream;
    let mut events: Vec<StreamEvent> = Vec::new();
    let c2s_recs = parse_records(c2s, &mut events);
    let s2c_recs = parse_records(s2c, &mut events);

    let c2s_hs = collect_plain_handshake(&c2s_recs);
    let s2c_hs = collect_plain_handshake(&s2c_recs);
    let c_res = parse_plain_handshake(&c2s_hs, c2s, &mut events);
    let s_res = parse_plain_handshake(&s2c_hs, s2c, &mut events);

    let mut alpn: Option<String> = c_res
        .client_hello
        .as_ref()
        .and_then(|ch| ch.alpn.first().cloned());
    if let Some((sh, _, _)) = &s_res.server_hello {
        if let Some(a) = sh.alpn.first() {
            alpn = Some(a.clone());
        }
    }

    let mut plaintext: Option<(ByteStream, ByteStream)> = None;
    if let (Some(kl), Some(ch), Some((sh, sh_end, sh_frame))) =
        (keylog, &c_res.client_hello, &s_res.server_hello)
    {
        let suite = sh.cipher_suite;
        let entry = kl.get(&ch.random);
        match suite_info(suite) {
            None => {
                if entry.is_some() {
                    let mut ev = StreamEvent::new(*sh_frame, "tls", "Transport Layer Security");
                    ev.expert(
                        Severity::Note,
                        "Protocol",
                        &format!(
                            "TLS cipher suite {} not supported for decryption",
                            hex_u16(suite)
                        ),
                    );
                    ev.set_info("TLS");
                    events.push(ev);
                }
            }
            Some(si) => {
                if sh.chosen_version == 0x0304 {
                    if let Some(entry) = entry {
                        let mut pc2s = ByteStream::new();
                        let mut ps2c = ByteStream::new();
                        decrypt_tls13_dir(
                            &c2s_recs,
                            *sh_end,
                            entry.client_handshake_secret.as_deref(),
                            entry.client_traffic_secret_0.as_deref(),
                            suite,
                            &mut events,
                            &mut pc2s,
                            &mut alpn,
                        );
                        decrypt_tls13_dir(
                            &s2c_recs,
                            *sh_end,
                            entry.server_handshake_secret.as_deref(),
                            entry.server_traffic_secret_0.as_deref(),
                            suite,
                            &mut events,
                            &mut ps2c,
                            &mut alpn,
                        );
                        if !pc2s.is_empty() || !ps2c.is_empty() {
                            plaintext = Some((pc2s, ps2c));
                        }
                    }
                } else {
                    // TLS 1.2 (and earlier): master secret from keylog, or via RSA kx.
                    let mut ms: Option<Vec<u8>> =
                        entry.and_then(|e| e.master_secret.clone());
                    if ms.is_none() && si.kx == KeyExchange::Rsa {
                        match kl.rsa_key() {
                            Some(rsa) => {
                                if let Some(cke) = c_res.client_key_exchange.as_deref() {
                                    ms = rsa_master_secret(
                                        rsa,
                                        cke,
                                        si.prf,
                                        sh.chosen_version,
                                        &ch.random,
                                        &sh.random,
                                    );
                                }
                            }
                            None => {
                                let mut ev = StreamEvent::new(
                                    *sh_frame,
                                    "tls",
                                    "Transport Layer Security",
                                );
                                ev.expert(
                                    Severity::Note,
                                    "Protocol",
                                    "RSA key exchange requires server private key (open key=...)",
                                );
                                ev.set_info("TLS");
                                events.push(ev);
                            }
                        }
                    }
                    if let Some(ms) = ms.as_deref() {
                        let mut pc2s = ByteStream::new();
                        let mut ps2c = ByteStream::new();
                        match si.mode {
                            SuiteMode::Aead(alg) => {
                                decrypt_tls12_dir(
                                    &c2s_recs,
                                    ms,
                                    &ch.random,
                                    &sh.random,
                                    si.prf,
                                    alg,
                                    true,
                                    &mut events,
                                    &mut pc2s,
                                    &mut alpn,
                                );
                                decrypt_tls12_dir(
                                    &s2c_recs,
                                    ms,
                                    &ch.random,
                                    &sh.random,
                                    si.prf,
                                    alg,
                                    false,
                                    &mut events,
                                    &mut ps2c,
                                    &mut alpn,
                                );
                            }
                            SuiteMode::Cbc { key_len, mac } => {
                                if sh.chosen_version >= 0x0303 {
                                    decrypt_tls12_cbc_dir(
                                        &c2s_recs,
                                        ms,
                                        &ch.random,
                                        &sh.random,
                                        si.prf,
                                        key_len,
                                        mac,
                                        true,
                                        &mut events,
                                        &mut pc2s,
                                        &mut alpn,
                                    );
                                    decrypt_tls12_cbc_dir(
                                        &s2c_recs,
                                        ms,
                                        &ch.random,
                                        &sh.random,
                                        si.prf,
                                        key_len,
                                        mac,
                                        false,
                                        &mut events,
                                        &mut ps2c,
                                        &mut alpn,
                                    );
                                } else if sh.chosen_version == 0x0301
                                    || sh.chosen_version == 0x0302
                                {
                                    // TLS 1.0 / TLS 1.1 CBC: legacy MD5/SHA1 PRF;
                                    // 1.0 uses implicit chained IVs, 1.1 explicit IVs.
                                    decrypt_legacy_cbc_dir(
                                        sh.chosen_version,
                                        &c2s_recs,
                                        ms,
                                        &ch.random,
                                        &sh.random,
                                        key_len,
                                        mac,
                                        true,
                                        &mut events,
                                        &mut pc2s,
                                        &mut alpn,
                                    );
                                    decrypt_legacy_cbc_dir(
                                        sh.chosen_version,
                                        &s2c_recs,
                                        ms,
                                        &ch.random,
                                        &sh.random,
                                        key_len,
                                        mac,
                                        false,
                                        &mut events,
                                        &mut ps2c,
                                        &mut alpn,
                                    );
                                } else {
                                    let mut ev = StreamEvent::new(
                                        *sh_frame,
                                        "tls",
                                        "Transport Layer Security",
                                    );
                                    ev.expert(
                                        Severity::Note,
                                        "Protocol",
                                        "TLS 1.0 CBC decryption not supported",
                                    );
                                    ev.set_info("TLS");
                                    events.push(ev);
                                }
                            }
                        }
                        if !pc2s.is_empty() || !ps2c.is_empty() {
                            plaintext = Some((pc2s, ps2c));
                        }
                    }
                }
            }
        }
    }

    TlsStreamOutcome {
        events,
        plaintext,
        alpn,
    }
}
