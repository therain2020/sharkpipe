//! Optional online reverse-DNS (PTR) resolution for `CaptureOptions.resolve == true`.
//!
//! Best-effort and strictly opt-in: only invoked for `global` IPv4 addresses that
//! were not resolved from in-capture DNS answers. Uses std only (a minimal DNS PTR
//! query over `UdpSocket`, 400 ms timeout per server), discovers the system
//! nameservers via `netsh`/`ipconfig` on Windows (or `/etc/resolv.conf` elsewhere)
//! with a `1.1.1.1` fallback, and caches every lookup (including misses) per
//! capture. Any failure is silent (returns `None`). This module is never exercised
//! with `resolve == true` in the test-suite to keep tests deterministic and offline.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
#[cfg(not(target_arch = "wasm32"))]
use std::net::{SocketAddr, UdpSocket};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
const DNS_PORT: u16 = 53;
#[cfg(not(target_arch = "wasm32"))]
const TIMEOUT: Duration = Duration::from_millis(400);
const MAX_SERVERS: usize = 2;
const QUERY_ID: u16 = 0x5348;
const FALLBACK_DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const MAX_POINTER_JUMPS: u32 = 16;

pub struct PtrResolver {
    servers: Vec<Ipv4Addr>,
    cache: BTreeMap<String, Option<String>>,
}

impl PtrResolver {
    pub fn new() -> Self {
        PtrResolver {
            servers: discover_servers(),
            cache: BTreeMap::new(),
        }
    }

    /// Resolve `ip` (dotted quad) to a hostname via PTR, caching the outcome.
    pub fn resolve(&mut self, ip: &str) -> Option<String> {
        if let Some(hit) = self.cache.get(ip) {
            return hit.clone();
        }
        let result = self.query(ip);
        self.cache.insert(ip.to_string(), result.clone());
        result
    }

    fn query(&self, ip: &str) -> Option<String> {
        let addr: Ipv4Addr = ip.parse().ok()?;
        let packet = build_ptr_query(addr);
        for server in &self.servers {
            if let Some(resp) = exchange(*server, &packet) {
                if let Some(name) = parse_ptr_response(&resp) {
                    return Some(name);
                }
            }
        }
        None
    }
}

impl Default for PtrResolver {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn exchange(server: Ipv4Addr, query: &[u8]) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.set_read_timeout(Some(TIMEOUT)).ok()?;
    sock.set_write_timeout(Some(TIMEOUT)).ok()?;
    let dst = SocketAddr::from((server, DNS_PORT));
    sock.connect(dst).ok()?;
    sock.send(query).ok()?;
    let mut buf = [0u8; 512];
    let n = sock.recv(&mut buf).ok()?;
    Some(buf[..n].to_vec())
}

/// wasm32-unknown-unknown has no raw UDP sockets: online reverse DNS is
/// unavailable and every lookup misses (the session layer rejects
/// `resolve=true` on wasm before ever reaching this point).
#[cfg(target_arch = "wasm32")]
fn exchange(_server: Ipv4Addr, _query: &[u8]) -> Option<Vec<u8>> {
    None
}

fn encode_name(labels: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in labels {
        let bytes = l.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            continue;
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    out
}

/// Build a minimal recursive PTR query for `a.b.c.d` (`d.c.b.a.in-addr.arpa`).
pub(crate) fn build_ptr_query(addr: Ipv4Addr) -> Vec<u8> {
    let [a, b, c, d] = addr.octets();
    let s1 = d.to_string();
    let s2 = c.to_string();
    let s3 = b.to_string();
    let s4 = a.to_string();
    let qname = encode_name(&[&s1, &s2, &s3, &s4, "in-addr", "arpa"]);
    let mut p = Vec::with_capacity(12 + qname.len() + 4);
    p.extend_from_slice(&QUERY_ID.to_be_bytes());
    p.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, recursion desired
    p.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    p.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // ancount, nscount, arcount
    p.extend_from_slice(&qname);
    p.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
    p.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    p
}

/// Decode a DNS name (RFC 1035 labels + compression pointers) starting at `start`.
fn parse_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut next_pos: Option<usize> = None;
    let mut jumps: u32 = 0;
    let mut total: usize = 0;
    loop {
        let b = *msg.get(pos)?;
        if b & 0xC0 == 0xC0 {
            let b2 = *msg.get(pos.checked_add(1)?)?;
            let ptr = (((b & 0x3f) as usize) << 8) | (b2 as usize);
            if next_pos.is_none() {
                next_pos = Some(pos + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return None;
            }
            pos = ptr;
        } else if b & 0xC0 != 0 {
            return None;
        } else if b == 0 {
            let end = next_pos.unwrap_or(pos + 1);
            let name = labels.join(".");
            return Some((name, end));
        } else {
            let len = b as usize;
            if len > 63 {
                return None;
            }
            let s = pos.checked_add(1)?;
            let e = s.checked_add(len)?;
            let bytes = msg.get(s..e)?;
            total += len + 1;
            if total > 255 {
                return None;
            }
            labels.push(String::from_utf8_lossy(bytes).into_owned());
            pos = e;
        }
    }
}

fn be_u16(d: &[u8]) -> Option<u16> {
    d.get(0..2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

/// Parse a PTR response; returns the first PTR target with no trailing dot.
pub(crate) fn parse_ptr_response(msg: &[u8]) -> Option<String> {
    if msg.len() < 12 {
        return None;
    }
    let id = be_u16(&msg[0..2])?;
    if id != QUERY_ID {
        return None;
    }
    let flags = be_u16(&msg[2..4])?;
    if (flags & 0x8000) == 0 || (flags & 0x000f) != 0 {
        return None;
    }
    let qdcount = be_u16(&msg[4..6])? as usize;
    let ancount = be_u16(&msg[6..8])? as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount.min(8) {
        let (_, next) = parse_name(msg, pos)?;
        pos = next.checked_add(4)?;
        if pos > msg.len() {
            return None;
        }
    }
    for _ in 0..ancount.min(16) {
        let (_, next) = parse_name(msg, pos)?;
        pos = next;
        if pos + 10 > msg.len() {
            return None;
        }
        let rtype = be_u16(&msg[pos..pos + 2])?;
        let rclass = be_u16(&msg[pos + 2..pos + 4])?;
        let rdlength = be_u16(&msg[pos + 8..pos + 10])? as usize;
        let rdata_off = pos + 10;
        let rdata_end = rdata_off.checked_add(rdlength)?;
        if rdata_end > msg.len() {
            return None;
        }
        if rtype == 12 && rclass == 1 {
            let (name, _) = parse_name(msg, rdata_off)?;
            if !name.is_empty() {
                return Some(name);
            }
            return None;
        }
        pos = rdata_end;
    }
    None
}

/// Extract dotted-quad IPv4 tokens from a chunk of text.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn extract_ipv4s(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for token in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        if token.len() < 7 || token.len() > 15 {
            continue;
        }
        if let Ok(ip) = token.parse::<Ipv4Addr>() {
            if !ip.is_unspecified() && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

fn discover_servers() -> Vec<Ipv4Addr> {
    let mut servers = discover_platform_servers();
    if servers.is_empty() {
        servers.push(FALLBACK_DNS);
    }
    servers.truncate(MAX_SERVERS);
    servers
}

#[cfg(windows)]
fn discover_platform_servers() -> Vec<Ipv4Addr> {
    use std::process::{Command, Stdio};
    let mut servers = Vec::new();
    if let Ok(out) = Command::new("netsh")
        .args(["interface", "ipv4", "show", "dnsservers"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        // netsh prints one interface header per adapter followed by lines such as
        // "DNS servers configured through DHCP: 192.168.1.1" (localized text keeps
        // the latin "DNS" acronym, and the colon may be full-width).
        for line in text.lines() {
            if line.to_ascii_lowercase().contains("dns") {
                for ip in extract_ipv4s(line) {
                    if !servers.contains(&ip) {
                        servers.push(ip);
                    }
                }
            }
        }
    }
    if servers.is_empty() {
        if let Ok(out) = Command::new("ipconfig")
            .arg("/all")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                // Works for English ("DNS Servers") and localized output (which
                // still keeps the "DNS" latin acronym, e.g. "DNS 服务器").
                if line.to_ascii_lowercase().contains("dns") {
                    for ip in extract_ipv4s(line) {
                        if !servers.contains(&ip) {
                            servers.push(ip);
                        }
                    }
                }
            }
        }
    }
    servers
}

#[cfg(target_arch = "wasm32")]
fn discover_platform_servers() -> Vec<Ipv4Addr> {
    // No filesystem (/etc/resolv.conf) and no sockets on wasm.
    Vec::new()
}

#[cfg(all(not(windows), not(target_arch = "wasm32")))]
fn discover_platform_servers() -> Vec<Ipv4Addr> {
    let mut servers = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                for ip in extract_ipv4s(rest) {
                    if !servers.contains(&ip) {
                        servers.push(ip);
                    }
                }
            }
        }
    }
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptr_query_is_well_formed() {
        let q = build_ptr_query(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(&q[0..2], &QUERY_ID.to_be_bytes());
        assert_eq!(&q[2..4], &[0x01, 0x00]); // standard query, RD
        assert_eq!(&q[4..6], &[0x00, 0x01]); // qdcount 1
        let expected = encode_name(&["4", "3", "2", "1", "in-addr", "arpa"]);
        assert_eq!(&q[12..12 + expected.len()], &expected[..]);
        let tail = &q[q.len() - 4..];
        assert_eq!(tail, &[0, 12, 0, 1]); // QTYPE PTR, QCLASS IN
    }

    #[test]
    fn parse_ptr_response_extracts_name() {
        let qname = encode_name(&["4", "3", "2", "1", "in-addr", "arpa"]);
        let rdata = encode_name(&["host", "example", "com"]);
        let mut m = Vec::new();
        m.extend_from_slice(&QUERY_ID.to_be_bytes());
        m.extend_from_slice(&0x8180u16.to_be_bytes()); // response, no error
        m.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        m.extend_from_slice(&1u16.to_be_bytes()); // ancount
        m.extend_from_slice(&[0, 0, 0, 0]);
        m.extend_from_slice(&qname);
        m.extend_from_slice(&12u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        // Answer: owner pointer to offset 12, PTR, IN, TTL, rdata.
        m.extend_from_slice(&[0xc0, 0x0c]);
        m.extend_from_slice(&12u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&60u32.to_be_bytes());
        m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        m.extend_from_slice(&rdata);
        assert_eq!(parse_ptr_response(&m).as_deref(), Some("host.example.com"));

        // Wrong id → ignored.
        let mut bad_id = m.clone();
        bad_id[0] ^= 0xff;
        assert_eq!(parse_ptr_response(&bad_id), None);
        // Truncated → None, no panic.
        for cut in 0..m.len() {
            let _ = parse_ptr_response(&m[..cut]);
        }
    }

    #[test]
    fn extract_ipv4s_handles_localized_text() {
        let ips = extract_ipv4s("  DNS 服务器 . . . . . . . : 192.168.1.1 8.8.8.8");
        assert_eq!(
            ips,
            vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
        );
        assert!(extract_ipv4s("0.0.0.0").is_empty());
    }
}
