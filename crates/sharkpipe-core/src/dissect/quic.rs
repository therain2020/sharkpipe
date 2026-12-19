//! QUIC IETF dissection (RFC 9000 / RFC 9001 / RFC 9369) with HTTP/3 (RFC 9114).
//!
//! Supports long and short headers, Initial key derivation + decryption
//! (QUIC v1 and v2), header protection removal, CRYPTO frame reassembly into
//! TLS handshake messages (ClientHello SNI/ALPN/ciphers/JA3 fields attached to
//! the `quic` layer), and keylog-based 0-RTT/Handshake/1-RTT decryption (secrets
//! come from `CaptureOptions` via `ctx.state.keylog`, looked up by the
//! client_random seen in the Initial ClientHello). 0-RTT packets use the
//! client early secret; 1-RTT short-header packets track the Key Phase bit per
//! direction and follow RFC 9001 §6 key updates (emits `quic.key_phase`).
//!
//! Per-capture connection state lives in `ctx.state.ext` (`QuicState`, key
//! `"quic"`). STREAM frames are reassembled per connection; HTTP/3 frames
//! parsed out of the reassembled streams (via `h3`) are attached as
//! `reassembled` `http3` layers on the frame that completed them. Snapshots
//! for other dissectors are exposed through `QuicState`'s methods at the
//! bottom of this module.

use super::{data, h3, Ctx, PacketBuilder};
use crate::bytes::hex;
use crate::types::{FieldValue, Severity};
use md5::{Digest, Md5};
use sharkpipe_tlsdecrypt::{
    hkdf_expand_label, hkdf_extract, quic_ku_secret, AeadAlg, HashAlg, KeyLog,
};
use std::collections::BTreeMap;

const V1: u32 = 0x0000_0001;
const V2: u32 = 0x6b33_43cf;
const DRAFT29: u32 = 0xff00_001d;

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

// ---------------------------------------------------------------------------
// Public entry points (wired from udp.rs)
// ---------------------------------------------------------------------------

pub fn looks_like(p: &[u8]) -> bool {
    if p.len() < 7 {
        return false;
    }
    // Long header form bit and fixed bit must both be set.
    if p[0] & 0xc0 != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    if !matches!(version, V1 | V2 | DRAFT29) {
        return false;
    }
    let dcil = p[5] as usize;
    if dcil > 20 {
        return false;
    }
    let Some(scid_pos) = 6usize.checked_add(dcil) else {
        return false;
    };
    let Some(&scil) = p.get(scid_pos) else {
        return false;
    };
    let scil = scil as usize;
    if scil > 20 {
        return false;
    }
    scid_pos + 1 + scil <= p.len()
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end {
        data::dissect(ctx, frame, off, b);
        return;
    }

    let payload = &frame[off..end];
    let first_byte = payload[0];
    let long_form = first_byte & 0x80 != 0;
    if long_form {
        if parse_long(payload).is_none() {
            data::dissect(ctx, frame, off, b);
            return;
        }
    } else if !looks_like_short(payload) {
        data::dissect(ctx, frame, off, b);
        return;
    }

    let frame_no = ctx.frame_number;
    // Per-capture QUIC state lives in DissectorState.ext; keys come from
    // DissectorState.keylog (populated from CaptureOptions).
    let fallback: Option<usize> = {
        let keylog = ctx.state.keylog.as_ref();
        let st: &mut QuicState = ctx.state.ext.get_or_default_mut::<QuicState>("quic");
        dissect_payload(st, keylog, frame_no, frame, off, b)
    };
    if let Some(at) = fallback {
        data::dissect(ctx, frame, at, b);
    }
}

// ---------------------------------------------------------------------------
// Per-capture state (cross-packet state for QUIC connections)
// ---------------------------------------------------------------------------

/// QUIC connection table for one capture, stored in `DissectorState.ext`
/// under key `"quic"`.
#[derive(Default)]
pub(crate) struct QuicState {
    conns: Vec<ConnState>,
}

/// Reassembly buffer keyed by stream offset (contiguous prefix in `buf`,
/// out-of-order chunks held in `pending`).
#[derive(Debug, Clone, Default)]
struct Reasm {
    buf: Vec<u8>,
    pending: BTreeMap<u64, Vec<u8>>,
}

impl Reasm {
    fn push(&mut self, off: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let cur = self.buf.len() as u64;
        if off > cur {
            let e = self.pending.entry(off).or_default();
            if data.len() > e.len() {
                *e = data.to_vec();
            }
            return;
        }
        let start = off as usize;
        let mut d = data;
        if start < self.buf.len() {
            let skip = self.buf.len() - start;
            if skip >= d.len() {
                return;
            }
            d = &d[skip..];
        }
        self.buf.extend_from_slice(d);
        loop {
            let next = self.buf.len() as u64;
            let keys: Vec<u64> = self.pending.range(..=next).map(|(k, _)| *k).collect();
            if keys.is_empty() {
                break;
            }
            let mut progressed = false;
            for k in keys {
                if let Some(chunk) = self.pending.remove(&k) {
                    let skip = next.saturating_sub(k) as usize;
                    if skip < chunk.len() {
                        self.buf.extend_from_slice(&chunk[skip..]);
                        progressed = true;
                    }
                }
            }
            if !progressed {
                break;
            }
        }
    }
}

#[derive(Default, Clone)]
struct StreamState {
    reasm: Reasm,
    fin: bool,
    frames: Vec<u32>,
    /// HTTP/3 parser state for this stream (incremental over `reasm.buf`).
    h3: h3::StreamH3,
}

#[derive(Clone)]
struct SecretPair {
    client: Vec<u8>,
    server: Vec<u8>,
}

#[derive(Default, Clone)]
struct ConnState {
    #[allow(dead_code)]
    number: u64,
    initial_dcid: Vec<u8>,
    cids: Vec<Vec<u8>>,
    /// CRYPTO byte streams per (level 0=Initial/1=Handshake, dir 0=c2s/1=s2c).
    crypto: [[Reasm; 2]; 2],
    /// Number of bytes of the CRYPTO stream already parsed as handshake msgs.
    hs_parsed: [[usize; 2]; 2],
    client_random: Option<Vec<u8>>,
    hs_secrets: Option<SecretPair>,
    app_secrets: Option<SecretPair>,
    /// TLS 1.3 early secret for 0-RTT (client -> server only), from keylog
    /// `CLIENT_EARLY_TRAFFIC_SECRET`.
    early_secret: Option<Vec<u8>>,
    /// 1-RTT key state (per direction, tracks key-phase generations).
    app_state: Option<AppState>,
    /// Largest decoded packet number per (level 0=Initial/1=Handshake/2=1-RTT/3=0-RTT, dir).
    largest_pn: [[Option<u64>; 2]; 4],
    streams: BTreeMap<u64, StreamState>,
    sni: Option<String>,
    alpn: Option<String>,
    /// HTTP/3 + QPACK connection state (dynamic tables per peer).
    h3: h3::ConnH3,
}

impl ConnState {
    fn add_cid(&mut self, cid: &[u8]) {
        if !self.cids.iter().any(|c| c.as_slice() == cid) {
            self.cids.push(cid.to_vec());
        }
    }
}

// ---------------------------------------------------------------------------
// Keys / header protection / AEAD
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct PacketKeys {
    alg: AeadAlg,
    client_key: Vec<u8>,
    client_iv: [u8; 12],
    client_hp: Vec<u8>,
    server_key: Vec<u8>,
    server_iv: [u8; 12],
    server_hp: Vec<u8>,
}

impl PacketKeys {
    fn key(&self, dir: usize) -> &[u8] {
        if dir == 0 {
            &self.client_key
        } else {
            &self.server_key
        }
    }
    fn iv(&self, dir: usize) -> [u8; 12] {
        if dir == 0 {
            self.client_iv
        } else {
            self.server_iv
        }
    }
    fn hp(&self, dir: usize) -> &[u8] {
        if dir == 0 {
            &self.client_hp
        } else {
            &self.server_hp
        }
    }
}

fn packet_keys_from_secrets(
    hash: HashAlg,
    alg: AeadAlg,
    client_secret: &[u8],
    server_secret: &[u8],
    labels: (&str, &str, &str),
) -> PacketKeys {
    let kl = alg.key_len();
    let expand = |secret: &[u8], label: &str, len: usize| -> Vec<u8> {
        hkdf_expand_label(hash, secret, label, &[], len)
    };
    let make_iv = |secret: &[u8]| -> [u8; 12] {
        let v = expand(secret, labels.1, 12);
        let mut a = [0u8; 12];
        let n = v.len().min(12);
        a[..n].copy_from_slice(&v[..n]);
        a
    };
    PacketKeys {
        alg,
        client_key: expand(client_secret, labels.0, kl),
        client_iv: make_iv(client_secret),
        client_hp: expand(client_secret, labels.2, kl),
        server_key: expand(server_secret, labels.0, kl),
        server_iv: make_iv(server_secret),
        server_hp: expand(server_secret, labels.2, kl),
    }
}

fn version_labels(version: u32) -> (&'static str, &'static str, &'static str) {
    if version == V2 {
        ("quicv2 key", "quicv2 iv", "quicv2 hp")
    } else {
        ("quic key", "quic iv", "quic hp")
    }
}

fn derive_initial_keys(dcid: &[u8], version: u32) -> Option<PacketKeys> {
    let salt: &[u8] = match version {
        V1 => &SALT_V1,
        V2 => &SALT_V2,
        _ => return None,
    };
    let initial_secret = hkdf_extract(HashAlg::Sha256, salt, dcid);
    let client_secret = hkdf_expand_label(HashAlg::Sha256, &initial_secret, "client in", &[], 32);
    let server_secret = hkdf_expand_label(HashAlg::Sha256, &initial_secret, "server in", &[], 32);
    Some(packet_keys_from_secrets(
        HashAlg::Sha256,
        AeadAlg::Aes128Gcm,
        &client_secret,
        &server_secret,
        version_labels(version),
    ))
}

fn keys_from_secret_pair(pair: &SecretPair, version: u32) -> Vec<PacketKeys> {
    let (hash, algs): (HashAlg, &[AeadAlg]) = match pair.client.len() {
        48 => (HashAlg::Sha384, &[AeadAlg::Aes256Gcm]),
        32 => (
            HashAlg::Sha256,
            &[AeadAlg::Aes128Gcm, AeadAlg::ChaCha20Poly1305],
        ),
        _ => return Vec::new(),
    };
    let labels = version_labels(version);
    algs.iter()
        .map(|alg| {
            packet_keys_from_secrets(
                hash,
                *alg,
                &pair.client,
                &pair.server,
                labels,
            )
        })
        .collect()
}

/// Keys derived from a single client secret (0-RTT early data): both sides of
/// the `PacketKeys` share the secret; only the client (dir 0) direction is
/// ever tried for 0-RTT packets.
fn keys_from_client_secret(secret: &[u8], version: u32) -> Vec<PacketKeys> {
    let (hash, algs): (HashAlg, &[AeadAlg]) = match secret.len() {
        48 => (HashAlg::Sha384, &[AeadAlg::Aes256Gcm]),
        32 => (
            HashAlg::Sha256,
            &[AeadAlg::Aes128Gcm, AeadAlg::ChaCha20Poly1305],
        ),
        _ => return Vec::new(),
    };
    let labels = version_labels(version);
    algs.iter()
        .map(|alg| packet_keys_from_secrets(hash, *alg, secret, secret, labels))
        .collect()
}

fn candidate_keys(conn: &ConnState, level: usize, version: u32) -> Vec<PacketKeys> {
    match level {
        0 => derive_initial_keys(&conn.initial_dcid, version)
            .into_iter()
            .collect(),
        1 => match &conn.hs_secrets {
            Some(p) => keys_from_secret_pair(p, version),
            None => Vec::new(),
        },
        2 => match &conn.app_secrets {
            Some(p) => keys_from_secret_pair(p, version),
            None => Vec::new(),
        },
        3 => match &conn.early_secret {
            Some(s) => keys_from_client_secret(s, version),
            None => Vec::new(),
        },
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// 1-RTT key phase / key update state (RFC 9001 section 6)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct GenKey {
    alg: AeadAlg,
    key: Vec<u8>,
    iv: [u8; 12],
}

/// Per-direction 1-RTT key state. The header protection key is derived from
/// the initial traffic secret and stays constant across key updates
/// (RFC 9001 section 6.1); only the AEAD key/IV change.
#[derive(Clone)]
struct AppDirState {
    hash: HashAlg,
    version: u32,
    /// (AEAD alg, hp key) candidate pairs fixed for the connection.
    hp: Vec<(AeadAlg, Vec<u8>)>,
    /// Current key-phase generation (0-based; phase bit = generation % 2).
    generation: u32,
    /// Traffic secret for the current generation.
    secret: Vec<u8>,
    /// Traffic secret for the previous generation (reordered packets).
    prev_secret: Option<Vec<u8>>,
}

impl AppDirState {
    fn algs(&self) -> &'static [AeadAlg] {
        match self.hash {
            HashAlg::Sha384 => &[AeadAlg::Aes256Gcm],
            HashAlg::Sha256 => &[AeadAlg::Aes128Gcm, AeadAlg::ChaCha20Poly1305],
        }
    }

    fn keys_for_secret(&self, secret: &[u8]) -> Vec<GenKey> {
        let labels = version_labels(self.version);
        self.algs()
            .iter()
            .map(|&alg| {
                let kl = alg.key_len();
                let key = hkdf_expand_label(self.hash, secret, labels.0, &[], kl);
                let ivv = hkdf_expand_label(self.hash, secret, labels.1, &[], 12);
                let mut iv = [0u8; 12];
                let n = ivv.len().min(12);
                iv[..n].copy_from_slice(&ivv[..n]);
                GenKey { alg, key, iv }
            })
            .collect()
    }

    fn next_secret(&self, secret: &[u8]) -> Vec<u8> {
        quic_ku_secret(self.hash, secret)
    }
}

#[derive(Clone)]
struct AppState {
    /// Index 0 = client -> server, 1 = server -> client.
    dirs: [AppDirState; 2],
}

fn make_app_dir(secret: &[u8]) -> Option<AppDirState> {
    let (hash, algs): (HashAlg, &[AeadAlg]) = match secret.len() {
        48 => (HashAlg::Sha384, &[AeadAlg::Aes256Gcm]),
        32 => (
            HashAlg::Sha256,
            &[AeadAlg::Aes128Gcm, AeadAlg::ChaCha20Poly1305],
        ),
        _ => return None,
    };
    let labels = version_labels(V1);
    let hp = algs
        .iter()
        .map(|&alg| {
            let kl = alg.key_len();
            (alg, hkdf_expand_label(hash, secret, labels.2, &[], kl))
        })
        .collect();
    Some(AppDirState {
        hash,
        version: V1,
        hp,
        generation: 0,
        secret: secret.to_vec(),
        prev_secret: None,
    })
}

fn make_app_state(pair: &SecretPair) -> Option<AppState> {
    Some(AppState {
        dirs: [
            make_app_dir(&pair.client)?,
            make_app_dir(&pair.server)?,
        ],
    })
}

/// Strip short-header protection and AEAD-open a 1-RTT packet, following the
/// Key Phase bit (RFC 9001 section 6). Returns the decrypted packet and the
/// unprotected Key Phase bit.
///
/// State machine per direction: generation N has phase bit N % 2. On each
/// packet we remove header protection using the fixed hp key, read the Key
/// Phase bit, and try candidate generations whose parity matches the bit, in
/// order: current (N), next (N+1), next+1 (N+2, bounded +2 ahead), previous
/// (N-1, to tolerate reordered packets). A successful match at N+1 or N+2
/// advances the generation; a previous-generation hit leaves state untouched.
fn try_decrypt_1rtt(
    conn: &mut ConnState,
    pkt: &[u8],
    pn_offset: usize,
) -> Option<(Decrypted, bool)> {
    if conn.app_state.is_none() {
        return None;
    }
    let sample_end = pn_offset.checked_add(20)?;
    if sample_end > pkt.len() {
        return None;
    }
    let sample = &pkt[pn_offset + 4..pn_offset + 20];

    for dir in 0..2usize {
        let dstate = conn.app_state.as_ref()?.dirs[dir].clone();
        for (hp_alg, hp_key) in &dstate.hp {
            let mask = hp_mask(hp_key, *hp_alg, sample);
            // Short header: the 5 least significant bits are masked.
            let first = pkt[0] ^ (mask[0] & 0x1f);
            let pn_len = ((first & 0x03) as usize) + 1;
            if pn_offset + pn_len > pkt.len() {
                continue;
            }
            let mut hdr = Vec::with_capacity(pn_offset + pn_len);
            hdr.extend_from_slice(&pkt[..pn_offset]);
            hdr[0] = first;
            let mut trunc: u64 = 0;
            for i in 0..pn_len {
                let byte = pkt[pn_offset + i] ^ mask[1 + i];
                trunc = (trunc << 8) | byte as u64;
                hdr.push(byte);
            }
            let phase = first & 0x04 != 0;
            let largest = conn.largest_pn[2][dir];
            let pn = decode_pn(trunc, pn_len * 8, largest);
            let Some(ct) = pkt.get(pn_offset + pn_len..) else {
                continue;
            };

            let g = dstate.generation;
            let s0 = dstate.secret.clone();
            let s1 = dstate.next_secret(&s0);
            let s2 = dstate.next_secret(&s1);
            let mut candidates: Vec<(u32, Vec<u8>)> = Vec::with_capacity(4);
            // Current, +1, +2 ahead (bounded), then previous generation.
            for (gen, secret) in [(g, &s0), (g + 1, &s1), (g + 2, &s2)] {
                if (gen % 2 == 1) == phase {
                    candidates.push((gen, secret.clone()));
                }
            }
            if let Some(prev) = &dstate.prev_secret {
                if g >= 1 && ((g - 1) % 2 == 1) == phase {
                    candidates.push((g - 1, prev.clone()));
                }
            }

            for (gen, secret) in candidates {
                let keys = dstate.keys_for_secret(&secret);
                for k in keys.iter().filter(|k| k.alg == *hp_alg) {
                    let mut nonce = k.iv;
                    let pn_be = pn.to_be_bytes();
                    for i in 0..8 {
                        nonce[4 + i] ^= pn_be[i];
                    }
                    let Some(plain) = k.alg.open(&k.key, &nonce, &hdr, ct) else {
                        continue;
                    };
                    if gen > g {
                        if let Some(app) = conn.app_state.as_mut() {
                            let ds = &mut app.dirs[dir];
                            ds.prev_secret = Some(if gen == g + 1 {
                                s0.clone()
                            } else {
                                s1.clone()
                            });
                            ds.secret = secret;
                            ds.generation = gen;
                        }
                    }
                    if conn.largest_pn[2][dir].map_or(true, |l| pn > l) {
                        conn.largest_pn[2][dir] = Some(pn);
                    }
                    return Some((Decrypted { pn, dir, plain }, phase));
                }
            }
        }
    }
    None
}

fn hp_mask(hp_key: &[u8], alg: AeadAlg, sample: &[u8]) -> [u8; 5] {
    let mut mask = [0u8; 5];
    if sample.len() < 16 {
        return mask;
    }
    match alg {
        AeadAlg::Aes128Gcm | AeadAlg::Aes256Gcm => {
            if let Some(aes) = sharkpipe_tlsdecrypt::aes::Aes::new(hp_key) {
                let mut block = [0u8; 16];
                block.copy_from_slice(&sample[..16]);
                let out = aes.encrypt_block(&block);
                mask.copy_from_slice(&out[..5]);
            }
        }
        AeadAlg::ChaCha20Poly1305 => {
            if hp_key.len() == 32 {
                let mut k = [0u8; 32];
                k.copy_from_slice(hp_key);
                let counter =
                    u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&sample[4..16]);
                let out = sharkpipe_tlsdecrypt::chacha20::block(&k, counter, &nonce);
                mask.copy_from_slice(&out[..5]);
            }
        }
    }
    mask
}

fn decode_pn(truncated: u64, nbits: usize, largest: Option<u64>) -> u64 {
    let Some(largest) = largest else {
        return truncated;
    };
    let expected = largest as i128 + 1;
    let pn_win = 1i128 << nbits;
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let mut candidate = (expected & !pn_mask) | (truncated as i128 & pn_mask);
    if candidate <= expected - pn_hwin && candidate < (1i128 << 62) - pn_win {
        candidate += pn_win;
    } else if candidate > expected + pn_hwin && candidate >= pn_win {
        candidate -= pn_win;
    }
    if candidate < 0 {
        0
    } else {
        candidate as u64
    }
}

struct Decrypted {
    pn: u64,
    dir: usize,
    plain: Vec<u8>,
}

/// Remove header protection and AEAD-open `pkt` with one direction's keys.
fn open_with_keys(
    pkt: &[u8],
    pn_offset: usize,
    keys: &PacketKeys,
    dir: usize,
    largest: Option<u64>,
) -> Option<(u64, Vec<u8>)> {
    // Sample is taken 4 bytes after the start of the packet number field.
    let sample_end = pn_offset.checked_add(20)?;
    if sample_end > pkt.len() {
        return None;
    }
    let sample = &pkt[pn_offset + 4..pn_offset + 20];
    let mask = hp_mask(keys.hp(dir), keys.alg, sample);
    let first = pkt[0] ^ (mask[0] & 0x0f);
    let pn_len = ((first & 0x03) as usize) + 1;
    if pn_offset + pn_len > pkt.len() {
        return None;
    }
    let mut hdr = Vec::with_capacity(pn_offset + pn_len);
    hdr.extend_from_slice(&pkt[..pn_offset]);
    hdr[0] = first;
    let mut trunc: u64 = 0;
    for i in 0..pn_len {
        let byte = pkt[pn_offset + i] ^ mask[1 + i];
        trunc = (trunc << 8) | byte as u64;
        hdr.push(byte);
    }
    let pn = decode_pn(trunc, pn_len * 8, largest);
    let mut nonce = keys.iv(dir);
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }
    let ct = pkt.get(pn_offset + pn_len..)?;
    let plain = keys.alg.open(keys.key(dir), &nonce, &hdr, ct)?;
    Some((pn, plain))
}

fn try_decrypt(
    pkt: &[u8],
    pn_offset: usize,
    level: usize,
    keys: &[PacketKeys],
    conn: &mut ConnState,
    dirs: &[usize],
) -> Option<Decrypted> {
    for k in keys {
        for &dir in dirs {
            let largest = conn.largest_pn[level][dir];
            if let Some((pn, plain)) = open_with_keys(pkt, pn_offset, k, dir, largest) {
                if largest.map_or(true, |l| pn > l) {
                    conn.largest_pn[level][dir] = Some(pn);
                }
                return Some(Decrypted { pn, dir, plain });
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Header parsing
// ---------------------------------------------------------------------------

fn get_varint(d: &[u8], pos: usize) -> Option<(u64, usize)> {
    let b0 = *d.get(pos)?;
    let len = 1usize << (b0 >> 6);
    let end = pos.checked_add(len)?;
    if end > d.len() {
        return None;
    }
    let mut v = (b0 & 0x3f) as u64;
    for i in 1..len {
        v = (v << 8) | d[pos + i] as u64;
    }
    Some((v, len))
}

fn looks_like_short(p: &[u8]) -> bool {
    // Short header: fixed bit set, form bit clear. Without connection state
    // assume the conventional 8-byte DCID and require room for pn + tag.
    p.len() >= 1 + 8 + 1 + 16 && p[0] & 0xc0 == 0x40
}

struct LongParsed {
    version: u32,
    /// Normalized packet type: 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry.
    ptype: Option<u8>,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    token_len: Option<u64>,
    pn_offset: usize,
    packet_len: usize,
    truncated: bool,
}

fn parse_long(slice: &[u8]) -> Option<LongParsed> {
    if slice.len() < 7 || slice[0] & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes([slice[1], slice[2], slice[3], slice[4]]);
    if !matches!(version, V1 | V2 | DRAFT29 | 0) {
        return None;
    }
    // Fixed bit is invariant for all versions except Version Negotiation.
    if version != 0 && slice[0] & 0x40 == 0 {
        return None;
    }
    let mut pos = 5usize;
    let dcil = *slice.get(pos)? as usize;
    pos += 1;
    if dcil > 20 {
        return None;
    }
    let dcid = slice.get(pos..pos.checked_add(dcil)?)?.to_vec();
    pos += dcil;
    let scil = *slice.get(pos)? as usize;
    pos += 1;
    if scil > 20 {
        return None;
    }
    let scid = slice.get(pos..pos.checked_add(scil)?)?.to_vec();
    pos += scil;

    if version == 0 {
        // Version Negotiation: no length field; occupies the rest of the datagram.
        return Some(LongParsed {
            version,
            ptype: None,
            dcid,
            scid,
            token_len: None,
            pn_offset: pos,
            packet_len: slice.len(),
            truncated: false,
        });
    }

    let raw_type = ((slice[0] >> 4) & 0x03) as u8;
    let ptype = if version == V2 {
        [3u8, 0, 1, 2][raw_type as usize]
    } else {
        raw_type
    };
    if ptype == 3 {
        // Retry: Token + 16-byte integrity tag, no length field.
        if slice.len() < pos + 16 {
            return None;
        }
        return Some(LongParsed {
            version,
            ptype: Some(3),
            dcid,
            scid,
            token_len: None,
            pn_offset: pos,
            packet_len: slice.len(),
            truncated: false,
        });
    }

    let mut token_len = None;
    if ptype == 0 {
        let (v, n) = get_varint(slice, pos)?;
        pos += n;
        token_len = Some(v);
        let skip = usize::try_from(v).ok()?;
        pos = pos.checked_add(skip)?;
        if pos > slice.len() {
            return None;
        }
    }
    let (length, n) = get_varint(slice, pos)?;
    pos += n;
    let pn_offset = pos;
    let declared = pn_offset.checked_add(usize::try_from(length).ok()?)?;
    let truncated = declared > slice.len();
    let packet_len = declared.min(slice.len());
    Some(LongParsed {
        version,
        ptype: Some(ptype),
        dcid,
        scid,
        token_len,
        pn_offset,
        packet_len,
        truncated,
    })
}

// ---------------------------------------------------------------------------
// Connection tracking
// ---------------------------------------------------------------------------

fn find_conn_by_cid(st: &QuicState, cid: &[u8], allow_empty: bool) -> Option<usize> {
    if cid.is_empty() {
        if !allow_empty {
            return None;
        }
        let matches: Vec<usize> = st
            .conns
            .iter()
            .enumerate()
            .filter(|(_, c)| c.cids.iter().any(|x| x.is_empty()))
            .map(|(i, _)| i)
            .collect();
        if matches.len() == 1 {
            return Some(matches[0]);
        }
        return None;
    }
    st.conns
        .iter()
        .position(|c| c.cids.iter().any(|x| x.as_slice() == cid))
}

fn resolve_long_conn(st: &mut QuicState, lp: &LongParsed) -> usize {
    if let Some(ci) = find_conn_by_cid(st, &lp.dcid, false) {
        return ci;
    }
    if let Some(ci) = find_conn_by_cid(st, &lp.scid, false) {
        return ci;
    }
    // Version Negotiation packets never create or belong to a connection.
    if lp.version == 0 {
        if let Some(ci) = find_conn_by_cid(st, &lp.dcid, true) {
            return ci;
        }
        if let Some(ci) = find_conn_by_cid(st, &lp.scid, true) {
            return ci;
        }
    } else if let Some(ci) = find_conn_by_cid(st, &lp.dcid, true) {
        return ci;
    }
    let number = st.conns.len() as u64;
    let mut conn = ConnState {
        number,
        initial_dcid: lp.dcid.clone(),
        ..Default::default()
    };
    conn.add_cid(&lp.dcid);
    conn.add_cid(&lp.scid);
    st.conns.push(conn);
    (number) as usize
}

struct ShortInfo {
    ci: usize,
    dcid_len: usize,
    dcid: Vec<u8>,
}

fn resolve_short_conn(st: &mut QuicState, slice: &[u8]) -> ShortInfo {
    for (i, c) in st.conns.iter().enumerate() {
        for cid in &c.cids {
            if cid.is_empty() {
                continue;
            }
            if slice.len() > 1 + cid.len() && &slice[1..1 + cid.len()] == cid.as_slice() {
                return ShortInfo {
                    ci: i,
                    dcid_len: cid.len(),
                    dcid: cid.clone(),
                };
            }
        }
    }
    // Unknown DCID: start a new connection assuming the conventional 8-byte CID.
    let dcid_len = 8usize.min(slice.len().saturating_sub(1));
    let dcid = slice[1..1 + dcid_len].to_vec();
    let number = st.conns.len() as u64;
    let mut conn = ConnState {
        number,
        initial_dcid: Vec::new(),
        ..Default::default()
    };
    conn.add_cid(&dcid);
    st.conns.push(conn);
    ShortInfo {
        ci: number as usize,
        dcid_len,
        dcid,
    }
}

// ---------------------------------------------------------------------------
// Payload walking (coalesced packets)
// ---------------------------------------------------------------------------

/// Walk the (possibly coalesced) QUIC packets in one UDP payload. Returns
/// `Some(offset)` when the remaining bytes must be dissected as `data`
/// (offset is `off` when nothing was emitted yet, or the current packet start).
fn dissect_payload(
    st: &mut QuicState,
    keylog: Option<&KeyLog>,
    frame_no: u32,
    frame: &[u8],
    off: usize,
    b: &mut PacketBuilder,
) -> Option<usize> {
    let payload = &frame[off..];
    let mut pos = 0usize;
    let mut emitted_any = false;
    let mut first_info: Option<String> = None;
    let mut h3_info: Option<String> = None;

    while pos < payload.len() {
        let slice = &payload[pos..];
        let abs_start = off + pos;
        if slice[0] & 0x80 != 0 {
            let Some(lp) = parse_long(slice) else {
                return Some(if emitted_any { abs_start } else { off });
            };
            let pkt_len = lp.packet_len.max(1).min(slice.len());
            let pkt = &slice[..pkt_len];
            let ci = resolve_long_conn(st, &lp);
            {
                let conn = &mut st.conns[ci];
                conn.add_cid(&lp.dcid);
                conn.add_cid(&lp.scid);
            }
            b.layer("quic", "QUIC IETF", abs_start, abs_start + pkt_len);
            b.field(
                "quic.header.form",
                "Header Form",
                FieldValue::U64(1),
                "Long Header",
            );
            let ver_disp = format!("0x{:08x}", lp.version);
            b.field(
                "quic.version",
                "Version",
                FieldValue::Str(ver_disp.clone()),
                ver_disp.clone(),
            );
            if let Some(pt) = lp.ptype {
                b.field(
                    "quic.long.packet_type",
                    "Long Packet Type",
                    FieldValue::U64(pt as u64),
                    packet_type_name(pt),
                );
            }
            let dcid_hex = hex(&lp.dcid);
            b.field(
                "quic.dcid",
                "Destination Connection ID",
                FieldValue::Str(dcid_hex.clone()),
                dcid_hex.clone(),
            );
            let scid_hex = hex(&lp.scid);
            b.field(
                "quic.scid",
                "Source Connection ID",
                FieldValue::Str(scid_hex.clone()),
                scid_hex.clone(),
            );
            if let Some(tl) = lp.token_len {
                b.field(
                    "quic.token_length",
                    "Token Length",
                    FieldValue::U64(tl),
                    tl.to_string(),
                );
            }
            b.field(
                "quic.connection.number",
                "Connection Number",
                FieldValue::U64(ci as u64),
                ci.to_string(),
            );

            if lp.truncated {
                b.expert(Severity::Note, "Malformed", "QUIC packet truncated");
            }

            let level = match lp.ptype {
                Some(0) => Some(0usize), // Initial
                Some(1) => Some(3usize), // 0-RTT (early data)
                Some(2) => Some(1usize), // Handshake
                _ => None,
            };

            let mut decrypted: Option<Decrypted> = None;
            if let Some(level) = level {
                if !lp.truncated && matches!(lp.version, V1 | V2) {
                    let keys = {
                        let conn = &st.conns[ci];
                        candidate_keys(conn, level, lp.version)
                    };
                    if !keys.is_empty() {
                        let conn = &mut st.conns[ci];
                        // 0-RTT is only sent by the client (dir 0).
                        let dirs: &[usize] = if level == 3 { &[0] } else { &[0, 1] };
                        decrypted = try_decrypt(pkt, lp.pn_offset, level, &keys, conn, dirs);
                    }
                }
            }

            let mut pkt_info = format!(
                "{} DCID={}",
                lp.ptype.map(packet_type_name).unwrap_or("Version Negotiation"),
                if dcid_hex.is_empty() { "-" } else { &dcid_hex }
            );
            match decrypted {
                Some(dec) => {
                    b.field(
                        "quic.packet_number",
                        "Packet Number",
                        FieldValue::U64(dec.pn),
                        dec.pn.to_string(),
                    );
                    b.field(
                        "quic.decrypted",
                        "Packet Decrypted",
                        FieldValue::Bool(true),
                        "true",
                    );
                    pkt_info = format!("{} PKN={}", pkt_info, dec.pn);
                    let plain = dec.plain;
                    let level_idx = level.unwrap_or(0);
                    if let Some(info) = emit_decrypted_payload(
                        st, keylog, ci, level_idx, dec.dir, &plain, frame_no, b,
                    ) {
                        h3_info = Some(info);
                    }
                }
                None => {
                    b.field(
                        "quic.decrypted",
                        "Packet Decrypted",
                        FieldValue::Bool(false),
                        "false",
                    );
                }
            }
            if first_info.is_none() {
                first_info = Some(pkt_info);
            }
            emitted_any = true;
            pos += pkt_len;
            if pkt_len == 0 {
                break;
            }
        } else if looks_like_short(slice) {
            let info = resolve_short_conn(st, slice);
            let pkt_len = slice.len();
            b.layer("quic", "QUIC IETF", abs_start, abs_start + pkt_len);
            b.field(
                "quic.header.form",
                "Header Form",
                FieldValue::U64(0),
                "Short Header",
            );
            let dcid_hex = hex(&info.dcid);
            b.field(
                "quic.dcid",
                "Destination Connection ID",
                FieldValue::Str(dcid_hex.clone()),
                dcid_hex.clone(),
            );
            b.field(
                "quic.connection.number",
                "Connection Number",
                FieldValue::U64(info.ci as u64),
                info.ci.to_string(),
            );
            let pn_offset = 1 + info.dcid_len;
            let opened = try_decrypt_1rtt(&mut st.conns[info.ci], slice, pn_offset);
            let mut decrypted = None;
            let mut key_phase: Option<bool> = None;
            if let Some((dec, phase)) = opened {
                key_phase = Some(phase);
                decrypted = Some(dec);
            }
            let mut pkt_info = format!(
                "Short Header DCID={}",
                if dcid_hex.is_empty() { "-" } else { &dcid_hex }
            );
            match decrypted {
                Some(dec) => {
                    b.field(
                        "quic.packet_number",
                        "Packet Number",
                        FieldValue::U64(dec.pn),
                        dec.pn.to_string(),
                    );
                    b.field(
                        "quic.decrypted",
                        "Packet Decrypted",
                        FieldValue::Bool(true),
                        "true",
                    );
                    if let Some(ph) = key_phase {
                        b.field(
                            "quic.key_phase",
                            "Key Phase",
                            FieldValue::Bool(ph),
                            if ph { "true" } else { "false" },
                        );
                    }
                    pkt_info = format!("{} PKN={}", pkt_info, dec.pn);
                    if let Some(info_txt) =
                        emit_decrypted_payload(st, keylog, info.ci, 2, dec.dir, &dec.plain, frame_no, b)
                    {
                        h3_info = Some(info_txt);
                    }
                }
                None => {
                    b.field(
                        "quic.decrypted",
                        "Packet Decrypted",
                        FieldValue::Bool(false),
                        "false",
                    );
                }
            }
            if first_info.is_none() {
                first_info = Some(pkt_info);
            }
            emitted_any = true;
            pos = payload.len();
        } else {
            return Some(if emitted_any { abs_start } else { off });
        }
    }

    if emitted_any {
        // Keep `PacketBuilder::last_end()` at/past the captured frame length
        // so the top-level padding safety net does not append a stray `data`
        // layer after the reassembled http3 layers.
        super::frag::guard_safety_net(b, frame.len());
        if let Some(info) = h3_info.or(first_info) {
            b.set_info(info);
        }
    }
    None
}

fn packet_type_name(pt: u8) -> &'static str {
    match pt {
        0 => "Initial",
        1 => "0-RTT",
        2 => "Handshake",
        3 => "Retry",
        _ => "Unknown",
    }
}

fn frame_type_name(t: u64) -> String {
    match t {
        0x00 => "PADDING".to_string(),
        0x01 => "PING".to_string(),
        0x02 => "ACK".to_string(),
        0x03 => "ACK (ECN)".to_string(),
        0x04 => "RESET_STREAM".to_string(),
        0x05 => "STOP_SENDING".to_string(),
        0x06 => "CRYPTO".to_string(),
        0x07 => "NEW_TOKEN".to_string(),
        0x08..=0x0f => "STREAM".to_string(),
        0x10 => "MAX_DATA".to_string(),
        0x11 => "MAX_STREAM_DATA".to_string(),
        0x12 => "MAX_STREAMS (bidi)".to_string(),
        0x13 => "MAX_STREAMS (uni)".to_string(),
        0x14 => "DATA_BLOCKED".to_string(),
        0x15 => "STREAM_DATA_BLOCKED".to_string(),
        0x16 => "STREAMS_BLOCKED (bidi)".to_string(),
        0x17 => "STREAMS_BLOCKED (uni)".to_string(),
        0x18 => "NEW_CONNECTION_ID".to_string(),
        0x19 => "RETIRE_CONNECTION_ID".to_string(),
        0x1a => "PATH_CHALLENGE".to_string(),
        0x1b => "PATH_RESPONSE".to_string(),
        0x1c => "CONNECTION_CLOSE".to_string(),
        0x1d => "CONNECTION_CLOSE (app)".to_string(),
        0x1e => "HANDSHAKE_DONE".to_string(),
        0x30 => "DATAGRAM".to_string(),
        0x31 => "DATAGRAM (len)".to_string(),
        other => format!("0x{:x}", other),
    }
}

// ---------------------------------------------------------------------------
// Frame scanning / payload handling
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FrameScan {
    types: Vec<u64>,
    crypto: Vec<(u64, Vec<u8>)>,
    streams: Vec<(u64, u64, Vec<u8>, bool)>,
}

fn skip_varints(d: &[u8], pos: &mut usize, count: usize) -> bool {
    for _ in 0..count {
        match get_varint(d, *pos) {
            Some((_, n)) => *pos += n,
            None => return false,
        }
    }
    true
}

/// Scan QUIC frames in a decrypted payload. Returns false if a frame is
/// malformed/unknown; frames scanned so far remain in `out`.
fn scan_frames(d: &[u8], out: &mut FrameScan) -> bool {
    let mut pos = 0usize;
    let mut in_padding = false;
    while pos < d.len() {
        let Some((ftype, n)) = get_varint(d, pos) else {
            return false;
        };
        pos += n;
        if ftype == 0x00 {
            if !in_padding {
                out.types.push(0);
                in_padding = true;
            }
            continue;
        }
        in_padding = false;
        out.types.push(ftype);
        match ftype {
            0x01 => {}
            0x02 | 0x03 => {
                let mut ack_range_count = 0u64;
                for i in 0..4 {
                    let Some((v, n)) = get_varint(d, pos) else {
                        return false;
                    };
                    pos += n;
                    if i == 2 {
                        ack_range_count = v;
                    }
                }
                if ack_range_count > 4096 {
                    return false;
                }
                for _ in 0..ack_range_count {
                    if !skip_varints(d, &mut pos, 2) {
                        return false;
                    }
                }
                if ftype == 0x03 && !skip_varints(d, &mut pos, 3) {
                    return false;
                }
            }
            0x04 => {
                if !skip_varints(d, &mut pos, 3) {
                    return false;
                }
            }
            0x05 => {
                if !skip_varints(d, &mut pos, 2) {
                    return false;
                }
            }
            0x06 => {
                let Some((off, n1)) = get_varint(d, pos) else {
                    return false;
                };
                pos += n1;
                let Some((len, n2)) = get_varint(d, pos) else {
                    return false;
                };
                pos += n2;
                let Ok(len) = usize::try_from(len) else {
                    return false;
                };
                let Some(end) = pos.checked_add(len) else {
                    return false;
                };
                let Some(chunk) = d.get(pos..end) else {
                    return false;
                };
                out.crypto.push((off, chunk.to_vec()));
                pos = end;
            }
            0x07 => {
                let Some((len, n)) = get_varint(d, pos) else {
                    return false;
                };
                pos += n;
                let Ok(len) = usize::try_from(len) else {
                    return false;
                };
                let Some(end) = pos.checked_add(len) else {
                    return false;
                };
                if end > d.len() {
                    return false;
                }
                pos = end;
            }
            0x08..=0x0f => {
                let Some((sid, n)) = get_varint(d, pos) else {
                    return false;
                };
                pos += n;
                let offset = if ftype & 0x04 != 0 {
                    let Some((o, n)) = get_varint(d, pos) else {
                        return false;
                    };
                    pos += n;
                    o
                } else {
                    0
                };
                let end = if ftype & 0x02 != 0 {
                    let Some((len, n)) = get_varint(d, pos) else {
                        return false;
                    };
                    pos += n;
                    let Ok(len) = usize::try_from(len) else {
                        return false;
                    };
                    let Some(e) = pos.checked_add(len) else {
                        return false;
                    };
                    if e > d.len() {
                        return false;
                    }
                    e
                } else {
                    d.len()
                };
                let chunk = d[pos..end].to_vec();
                pos = end;
                out.streams.push((sid, offset, chunk, ftype & 0x01 != 0));
            }
            0x10 | 0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x19 => {
                if !skip_varints(d, &mut pos, 1) {
                    return false;
                }
            }
            0x11 | 0x15 => {
                if !skip_varints(d, &mut pos, 2) {
                    return false;
                }
            }
            0x18 => {
                if !skip_varints(d, &mut pos, 2) {
                    return false;
                }
                let Some(&clen) = d.get(pos) else {
                    return false;
                };
                pos += 1;
                let Some(end) = pos.checked_add(clen as usize) else {
                    return false;
                };
                let Some(end2) = end.checked_add(16) else {
                    return false;
                };
                if end2 > d.len() {
                    return false;
                }
                pos = end2;
            }
            0x1a | 0x1b => {
                let Some(end) = pos.checked_add(8) else {
                    return false;
                };
                if end > d.len() {
                    return false;
                }
                pos = end;
            }
            0x1c => {
                if !skip_varints(d, &mut pos, 2) {
                    return false;
                }
                let Some((len, n)) = get_varint(d, pos) else {
                    return false;
                };
                pos += n;
                let Ok(len) = usize::try_from(len) else {
                    return false;
                };
                let Some(end) = pos.checked_add(len) else {
                    return false;
                };
                if end > d.len() {
                    return false;
                }
                pos = end;
            }
            0x1d => {
                if !skip_varints(d, &mut pos, 1) {
                    return false;
                }
                let Some((len, n)) = get_varint(d, pos) else {
                    return false;
                };
                pos += n;
                let Ok(len) = usize::try_from(len) else {
                    return false;
                };
                let Some(end) = pos.checked_add(len) else {
                    return false;
                };
                if end > d.len() {
                    return false;
                }
                pos = end;
            }
            0x1e => {}
            0x30 => {
                pos = d.len();
            }
            0x31 => {
                let Some((len, n)) = get_varint(d, pos) else {
                    return false;
                };
                pos += n;
                let Ok(len) = usize::try_from(len) else {
                    return false;
                };
                let Some(end) = pos.checked_add(len) else {
                    return false;
                };
                if end > d.len() {
                    return false;
                }
                pos = end;
            }
            _ => return false,
        }
    }
    true
}

fn emit_decrypted_payload(
    st: &mut QuicState,
    keylog: Option<&KeyLog>,
    ci: usize,
    level: usize,
    dir: usize,
    plain: &[u8],
    frame_no: u32,
    b: &mut PacketBuilder,
) -> Option<String> {
    let mut scan = FrameScan::default();
    let complete = scan_frames(plain, &mut scan);
    for t in &scan.types {
        b.field(
            "quic.frame.type",
            "Frame Type",
            FieldValue::U64(*t),
            frame_type_name(*t),
        );
    }
    if !complete {
        b.expert(
            Severity::Note,
            "Malformed",
            "QUIC frame parsing stopped at unknown or truncated frame",
        );
    }
    if !scan.crypto.is_empty() && level < 2 {
        {
            let conn = &mut st.conns[ci];
            for (off, chunk) in &scan.crypto {
                conn.crypto[level][dir].push(*off, chunk);
            }
        }
        process_crypto(st, keylog, ci, level, dir, b);
    }
    let mut touched: Vec<u64> = Vec::new();
    for (sid, off, chunk, fin) in &scan.streams {
        let conn = &mut st.conns[ci];
        let s = conn.streams.entry(*sid).or_default();
        s.reasm.push(*off, chunk);
        if *fin {
            s.fin = true;
        }
        if !s.frames.contains(&frame_no) {
            s.frames.push(frame_no);
        }
        if !touched.contains(sid) {
            touched.push(*sid);
        }
    }
    if touched.is_empty() {
        return None;
    }
    // HTTP/3 pass: parse newly contiguous STREAM bytes. Parsed frames are
    // attached as `reassembled` http3 layers on the current (completing) frame.
    let mut h3_info: Option<String> = None;
    let conn = &mut st.conns[ci];
    if !h3_allowed(conn.alpn.as_deref()) {
        return None;
    }
    let ConnState {
        streams,
        h3: conn_h3,
        ..
    } = conn;
    for sid in &touched {
        let Some(s) = streams.get_mut(sid) else {
            continue;
        };
        let outs = h3::process_stream(conn_h3, &mut s.h3, *sid, &s.reasm.buf);
        for o in &outs {
            emit_h3_frame(b, o);
            if let Some(info) = &o.info {
                h3_info = Some(info.clone());
            }
        }
    }
    h3_info
}

/// Only attempt HTTP/3 parsing when the connection's ALPN is HTTP/3 or has
/// not been observed yet (mid-stream capture); other ALPNs (doq, hq, ...) are
/// skipped.
fn h3_allowed(alpn: Option<&str>) -> bool {
    match alpn {
        None => true,
        Some(a) => a == "h3" || a.starts_with("h3-"),
    }
}

/// Attach one decoded HTTP/3 frame as a reassembled `http3` layer.
fn emit_h3_frame(b: &mut PacketBuilder, o: &h3::H3FrameOut) {
    b.set_reassembled(true);
    b.layer("http3", "HTTP/3", 0, 0);
    b.field(
        "http3.frame_type",
        "Frame Type",
        FieldValue::U64(o.frame_type),
        h3::frame_type_name(o.frame_type),
    );
    b.field(
        "http3.frame_length",
        "Frame Length",
        FieldValue::U64(o.frame_length),
        o.frame_length.to_string(),
    );
    for (name, value) in &o.headers {
        match name.as_str() {
            ":method" => b.field(
                "http.request.method",
                "Request Method",
                FieldValue::Str(value.clone()),
                value.clone(),
            ),
            ":path" => b.field(
                "http.request.uri",
                "Request URI",
                FieldValue::Str(value.clone()),
                value.clone(),
            ),
            ":authority" | "host" => b.field(
                "http.host",
                "Host",
                FieldValue::Str(value.clone()),
                value.clone(),
            ),
            ":status" => {
                if let Ok(code) = value.trim().parse::<u64>() {
                    b.field(
                        "http.response.code",
                        "Response Status Code",
                        FieldValue::U64(code),
                        code.to_string(),
                    );
                }
            }
            "user-agent" => b.field(
                "http.user_agent",
                "User-Agent",
                FieldValue::Str(value.clone()),
                value.clone(),
            ),
            _ => {}
        }
    }
    for note in &o.notes {
        b.expert(Severity::Note, "Protocol", note);
    }
    b.set_reassembled(false);
}

// ---------------------------------------------------------------------------
// TLS handshake message parsing from CRYPTO streams
// ---------------------------------------------------------------------------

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

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    let e = o.checked_add(2)?;
    d.get(o..e).map(|b| u16::from_be_bytes([b[0], b[1]]))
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
    hex(&digest[..])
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

struct ClientHelloInfo {
    legacy_version: u16,
    random: Vec<u8>,
    sni: Option<String>,
    alpn: Vec<String>,
    supported_versions: Vec<u16>,
    ciphers: Vec<u16>,
    ja3: String,
}

/// Same parsing/JA3 logic as `tls.rs`'s `parse_client_hello_info`.
fn parse_client_hello_info(body: &[u8]) -> Option<ClientHelloInfo> {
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

struct ServerHelloInfo {
    random: Vec<u8>,
    cipher_suite: u16,
    chosen_version: u16,
    sni: Option<String>,
    alpn: Vec<String>,
}

fn parse_server_hello_info(body: &[u8]) -> Option<ServerHelloInfo> {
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
                0x0010 => alpn = parse_alpn_list(edata),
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

fn emit_client_hello(b: &mut PacketBuilder, info: &ClientHelloInfo) {
    let ver = hex_u16(info.legacy_version);
    b.field(
        "tls.handshake.version",
        "Version",
        FieldValue::Str(ver.clone()),
        ver,
    );
    let random = hex(&info.random);
    b.field(
        "tls.handshake.random",
        "Random",
        FieldValue::Str(random.clone()),
        random,
    );
    if let Some(ref s) = info.sni {
        b.field(
            "tls.handshake.extensions_server_name",
            "Server Name",
            FieldValue::Str(s.clone()),
            s.clone(),
        );
    }
    if !info.alpn.is_empty() {
        let v = info.alpn.join(",");
        b.field(
            "tls.handshake.alpn.protocols",
            "ALPN protocols",
            FieldValue::Str(v.clone()),
            v,
        );
    }
    if !info.supported_versions.is_empty() {
        let v = info
            .supported_versions
            .iter()
            .map(|x| hex_u16(*x))
            .collect::<Vec<_>>()
            .join(",");
        b.field(
            "tls.handshake.supported_versions",
            "Supported versions",
            FieldValue::Str(v.clone()),
            v,
        );
    }
    for c in &info.ciphers {
        let h = hex_u16(*c);
        b.field(
            "tls.handshake.ciphersuite",
            "Cipher Suite",
            FieldValue::Str(h.clone()),
            h,
        );
    }
    b.field(
        "tls.handshake.ja3",
        "JA3 Fingerprint",
        FieldValue::Str(info.ja3.clone()),
        info.ja3.clone(),
    );
}

fn emit_server_hello(b: &mut PacketBuilder, info: &ServerHelloInfo) {
    let ver = hex_u16(info.chosen_version);
    b.field(
        "tls.handshake.version",
        "Version",
        FieldValue::Str(ver.clone()),
        ver,
    );
    let random = hex(&info.random);
    b.field(
        "tls.handshake.random",
        "Random",
        FieldValue::Str(random.clone()),
        random,
    );
    let cs = hex_u16(info.cipher_suite);
    b.field(
        "tls.handshake.ciphersuite",
        "Cipher Suite",
        FieldValue::Str(cs.clone()),
        cs,
    );
    if let Some(ref s) = info.sni {
        b.field(
            "tls.handshake.extensions_server_name",
            "Server Name",
            FieldValue::Str(s.clone()),
            s.clone(),
        );
    }
    if !info.alpn.is_empty() {
        let v = info.alpn.join(",");
        b.field(
            "tls.handshake.alpn.protocols",
            "ALPN protocols",
            FieldValue::Str(v.clone()),
            v,
        );
    }
}

fn process_crypto(
    st: &mut QuicState,
    keylog: Option<&KeyLog>,
    ci: usize,
    level: usize,
    dir: usize,
    b: &mut PacketBuilder,
) {
    loop {
        let parsed = {
            let conn = &mut st.conns[ci];
            let pos = conn.hs_parsed[level][dir];
            let buf = &conn.crypto[level][dir].buf;
            if pos + 4 > buf.len() {
                None
            } else {
                let htype = buf[pos];
                let hlen = ((buf[pos + 1] as usize) << 16)
                    | ((buf[pos + 2] as usize) << 8)
                    | buf[pos + 3] as usize;
                let body_start = pos + 4;
                match body_start.checked_add(hlen) {
                    Some(body_end) if body_end <= buf.len() => {
                        let body = if htype == 1 || htype == 2 {
                            buf[body_start..body_end].to_vec()
                        } else {
                            Vec::new()
                        };
                        conn.hs_parsed[level][dir] = body_end;
                        Some((htype, body))
                    }
                    _ => None,
                }
            }
        };
        let Some((htype, body)) = parsed else {
            break;
        };
        b.field(
            "tls.handshake.type",
            "Handshake Type",
            FieldValue::U64(htype as u64),
            handshake_type_name(htype),
        );
        match htype {
            1 => {
                if let Some(info) = parse_client_hello_info(&body) {
                    emit_client_hello(b, &info);
                    let entry = keylog.and_then(|k| k.get(&info.random)).cloned();
                    let conn = &mut st.conns[ci];
                    if conn.client_random.is_none() {
                        conn.client_random = Some(info.random.clone());
                    }
                    if conn.sni.is_none() {
                        conn.sni = info.sni.clone();
                    }
                    if conn.alpn.is_none() && !info.alpn.is_empty() {
                        conn.alpn = Some(info.alpn[0].clone());
                    }
                    if let Some(e) = entry {
                        if conn.early_secret.is_none() {
                            if let Some(es) = e.client_early_traffic_secret {
                                conn.early_secret = Some(es);
                            }
                        }
                        if conn.hs_secrets.is_none() {
                            if let (Some(c), Some(s)) =
                                (e.client_handshake_secret, e.server_handshake_secret)
                            {
                                conn.hs_secrets = Some(SecretPair { client: c, server: s });
                            }
                        }
                        if conn.app_state.is_none() {
                            if let (Some(c), Some(s)) =
                                (e.client_traffic_secret_0, e.server_traffic_secret_0)
                            {
                                let pair = SecretPair { client: c, server: s };
                                conn.app_state = make_app_state(&pair);
                                conn.app_secrets = Some(pair);
                            }
                        }
                    }
                }
            }
            2 => {
                if let Some(info) = parse_server_hello_info(&body) {
                    emit_server_hello(b, &info);
                    let conn = &mut st.conns[ci];
                    if conn.sni.is_none() {
                        conn.sni = info.sni.clone();
                    }
                    if conn.alpn.is_none() && !info.alpn.is_empty() {
                        conn.alpn = Some(info.alpn[0].clone());
                    }
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// pub(crate) API for the HTTP/3 dissector (M18)
// ---------------------------------------------------------------------------

/// Reassembled application stream data for one QUIC stream.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub(crate) struct QuicStream {
    pub id: u64,
    /// Contiguous reassembled bytes starting at stream offset 0.
    pub data: Vec<u8>,
    /// True if a STREAM frame with FIN was seen for this stream.
    pub fin: bool,
    /// Frames that contributed STREAM data (in arrival order).
    pub frames: Vec<u32>,
}

/// Per-connection snapshot of a decrypted QUIC connection.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub(crate) struct QuicConnectionInfo {
    pub number: u64,
    pub initial_dcid: Vec<u8>,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    /// Reassembled STREAM data keyed by QUIC stream id (client and server).
    pub streams: BTreeMap<u64, QuicStream>,
}

#[allow(dead_code)]
impl QuicStream {
    /// Callers derive unidirectional/bidirectional and initiator from the low
    /// bits of `id` per RFC 9000 §2.1.
    pub fn is_client_initiated(&self) -> bool {
        self.id & 0x01 == 0
    }

    pub fn is_unidirectional(&self) -> bool {
        self.id & 0x02 != 0
    }
}

fn conn_snapshot(c: &ConnState) -> QuicConnectionInfo {
    let streams = c
        .streams
        .iter()
        .map(|(id, s)| {
            (
                *id,
                QuicStream {
                    id: *id,
                    data: s.reasm.buf.clone(),
                    fin: s.fin,
                    frames: s.frames.clone(),
                },
            )
        })
        .collect();
    QuicConnectionInfo {
        number: c.number,
        initial_dcid: c.initial_dcid.clone(),
        sni: c.sni.clone(),
        alpn: c.alpn.clone(),
        streams,
    }
}

#[allow(dead_code)]
impl QuicState {
    /// All QUIC connections seen in the current capture, in first-seen order.
    pub(crate) fn connections(&self) -> Vec<QuicConnectionInfo> {
        self.conns.iter().map(conn_snapshot).collect()
    }

    /// Snapshot of connection `index` (0-based, matches `quic.connection.number`).
    pub(crate) fn connection(&self, index: u64) -> Option<QuicConnectionInfo> {
        self.conns.get(index as usize).map(conn_snapshot)
    }

    /// Reassembled bytes of a single stream of connection `index`.
    pub(crate) fn stream_data(&self, index: u64, stream_id: u64) -> Option<QuicStream> {
        self.conns
            .get(index as usize)
            .and_then(|c| c.streams.get(&stream_id))
            .map(|s| QuicStream {
                id: stream_id,
                data: s.reasm.buf.clone(),
                fin: s.fin,
                frames: s.frames.clone(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h3_stream_api_snapshot_reassembles_out_of_order() {
        let mut qs = QuicState::default();
        let mut conn = ConnState {
            number: 0,
            initial_dcid: vec![1, 2, 3, 4],
            ..Default::default()
        };
        conn.sni = Some("h3.example".to_string());
        conn.alpn = Some("h3".to_string());
        {
            let s = conn.streams.entry(0).or_default();
            s.reasm.push(0, b"abc");
            s.reasm.push(5, b"fg");
            s.reasm.push(3, b"de");
            s.reasm.push(7, b"h");
            s.fin = true;
            s.frames = vec![3, 1, 2, 4];
        }
        qs.conns.push(conn);

        let all = qs.connections();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].number, 0);
        assert_eq!(all[0].sni.as_deref(), Some("h3.example"));
        assert_eq!(all[0].alpn.as_deref(), Some("h3"));
        let st = qs.stream_data(0, 0).unwrap();
        assert_eq!(st.data, b"abcdefgh");
        assert!(st.fin);
        assert!(st.is_client_initiated());
        assert!(!st.is_unidirectional());
        assert_eq!(st.frames, vec![3, 1, 2, 4]);
        let c = qs.connection(0).unwrap();
        assert_eq!(c.initial_dcid, vec![1, 2, 3, 4]);
        assert!(qs.stream_data(0, 4).is_none());
        assert!(qs.connection(9).is_none());
    }
}
