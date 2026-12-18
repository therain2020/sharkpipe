//! Name and context resolution post-pass (M13).
//!
//! Runs after the per-frame dissectors and the stream post-pass
//! (`crate::capture::Capture::from_raw_with_options`). It never creates layers and
//! never touches byte ranges: it only appends extra `Field`s to existing layers of
//! the frames it is handed.
//!
//! What it emits (field contract: `plans/sharkpipe/design.md` §12.1):
//! * `ip.src.scope` / `ip.dst.scope`, `ipv6.src.scope` / `ipv6.dst.scope` — always
//!   added on `ip` / `ipv6` layers.
//! * `ip.src.resolved` / `ip.dst.resolved` — only when a hostname is known, either
//!   from in-capture DNS answers (A/AAAA/CNAME — any A record in a response maps to
//!   the queried name, which also covers CNAME chains) or, when
//!   `CaptureOptions.resolve == true`, from an online PTR lookup (global IPv4 only,
//!   best-effort, cached per capture; see `ptr`).
//! * `eth.src.vendor` / `eth.dst.vendor` — MAC OUI vendor lookup (embedded table).
//! * `tcp.srcport.service` / `tcp.dstport.service` and `udp.*` — well-known port
//!   service names (embedded table).
//!
//! Deterministic: only sorted tables and `BTreeMap`s are used. Idempotent: a field
//! that already exists on the layer is left alone.

use crate::capture::CaptureOptions;
use crate::types::{Field, FieldValue, Layer, Packet};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[path = "names/ptr.rs"]
mod ptr;
#[path = "names/tables.rs"]
mod tables;

/// Annotate `frames` in place with resolved names, address scopes, MAC vendors and
/// well-known port services.
pub fn annotate(frames: &mut [Packet], options: &CaptureOptions) {
    let dns_map = collect_dns_map(frames);
    let mut resolver = if options.resolve {
        Some(ptr::PtrResolver::new())
    } else {
        None
    };
    for frame in frames.iter_mut() {
        for layer in frame.layers.iter_mut() {
            match layer.protocol.as_str() {
                "eth" => annotate_eth(layer),
                "ip" => annotate_ip(layer, &dns_map, &mut resolver),
                "ipv6" => annotate_ipv6(layer),
                "tcp" => annotate_ports(layer, "tcp"),
                "udp" => annotate_ports(layer, "udp"),
                _ => {}
            }
        }
    }
}

// ---------------------------------------------------------------------------
// In-capture DNS answer map
// ---------------------------------------------------------------------------

/// Build `ipv4 address -> hostname` from DNS response layers. First answer wins.
///
/// `dns.a` records are mapped to the message's first `dns.qry.name`; when a
/// response carries a CNAME chain the final A records belong to the queried name,
/// which is exactly what we want. (AAAA answers are collected into the same map
/// but there is no `ipv6.*.resolved` field in the contract, so they are unused.)
fn collect_dns_map(frames: &[Packet]) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for frame in frames {
        for layer in &frame.layers {
            if layer.protocol != "dns" {
                continue;
            }
            let is_response = layer
                .fields
                .iter()
                .any(|f| f.name == "dns.flags.response" && matches!(f.value, FieldValue::Bool(true)));
            if !is_response {
                continue;
            }
            let Some(qname) = layer
                .fields
                .iter()
                .find(|f| f.name == "dns.qry.name")
                .and_then(|f| f.value.as_str())
                .map(|s| s.to_string())
            else {
                continue;
            };
            if qname.is_empty() || qname == "." {
                continue;
            }
            for f in &layer.fields {
                if f.name == "dns.a" {
                    if let Some(ip) = f.value.as_str() {
                        if !ip.is_empty() {
                            map.entry(ip.to_string()).or_insert_with(|| qname.clone());
                        }
                    }
                }
            }
        }
    }
    map
}

// ---------------------------------------------------------------------------
// Scope classification
// ---------------------------------------------------------------------------

/// Classify an IPv4 address into `loopback` / `link_local` / `multicast` /
/// `broadcast` / `private` / `reserved` / `global`.
pub fn ipv4_scope(ip: Ipv4Addr) -> &'static str {
    let o = ip.octets();
    if o == [255, 255, 255, 255] {
        return "broadcast";
    }
    if o[0] == 127 {
        return "loopback"; // 127.0.0.0/8
    }
    if o[0] == 169 && o[1] == 254 {
        return "link_local"; // 169.254.0.0/16
    }
    if (224..=239).contains(&o[0]) {
        return "multicast"; // 224.0.0.0/4
    }
    if o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
    {
        return "private"; // RFC 1918
    }
    if o[0] == 0 {
        return "reserved"; // 0.0.0.0/8 "this network"
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return "reserved"; // 100.64.0.0/10 CGNAT (RFC 6598)
    }
    if (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking, 198.18.0.0/15
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    {
        return "reserved";
    }
    if o[0] >= 240 {
        return "reserved"; // 240.0.0.0/4 (includes 255.255.255.255, handled above)
    }
    "global"
}

/// Classify an IPv6 address into `loopback` / `link_local` / `multicast` /
/// `private` / `reserved` / `global`.
///
/// Notes:
/// * IPv4-mapped addresses (`::ffff:a.b.c.d`) inherit the scope of the embedded
///   IPv4 address.
/// * `::` (unspecified) and the discard-only prefix `100::/64` are `reserved`.
/// * `fec0::/10` (deprecated site-local) is treated as `private`.
/// * `2001:db8::/32` (documentation, RFC 3849) is treated as `reserved` — it is
///   not globally routable. Tests use e.g. `2001:4860:4860::8888` for `global`.
pub fn ipv6_scope(ip: Ipv6Addr) -> &'static str {
    if ip == Ipv6Addr::LOCALHOST {
        return "loopback";
    }
    if ip == Ipv6Addr::UNSPECIFIED {
        return "reserved";
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_scope(v4);
    }
    let o = ip.octets();
    if o[0] == 0xff {
        return "multicast"; // ff00::/8
    }
    if o[0] == 0xfe && (o[1] & 0xc0) == 0x80 {
        return "link_local"; // fe80::/10
    }
    if o[0] == 0xfe && (o[1] & 0xc0) == 0xc0 {
        return "private"; // fec0::/10 site-local (deprecated)
    }
    if (o[0] & 0xfe) == 0xfc {
        return "private"; // fc00::/7 unique local
    }
    let segs = ip.segments();
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return "reserved"; // 2001:db8::/32 documentation
    }
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return "reserved"; // 100::/64 discard-only (RFC 6666)
    }
    "global"
}

// ---------------------------------------------------------------------------
// Embedded table lookups
// ---------------------------------------------------------------------------

fn oui_prefix(mac: &str) -> Option<String> {
    let mut hex: Vec<u8> = Vec::with_capacity(6);
    for c in mac.chars() {
        if let Some(d) = c.to_digit(16) {
            hex.push(d as u8);
            if hex.len() == 6 {
                break;
            }
        }
    }
    if hex.len() < 6 {
        return None;
    }
    Some(format!(
        "{:x}{:x}:{:x}{:x}:{:x}{:x}",
        hex[0], hex[1], hex[2], hex[3], hex[4], hex[5]
    ))
}

/// Vendor name for a MAC address from the embedded OUI table.
pub fn oui_vendor(mac: &str) -> Option<&'static str> {
    let prefix = oui_prefix(mac)?;
    tables::OUI_TABLE
        .binary_search_by(|(k, _)| (*k).cmp(prefix.as_str()))
        .ok()
        .map(|i| tables::OUI_TABLE[i].1)
}

/// Service name for a TCP/UDP port from the embedded table.
pub fn service_name(port: u16) -> Option<&'static str> {
    tables::SERVICE_TABLE
        .binary_search_by(|(p, _)| p.cmp(&port))
        .ok()
        .map(|i| tables::SERVICE_TABLE[i].1)
}

// ---------------------------------------------------------------------------
// Per-layer annotation
// ---------------------------------------------------------------------------

fn field_str(layer: &Layer, name: &str) -> Option<String> {
    layer
        .fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| f.value.as_str())
        .map(|s| s.to_string())
}

fn field_u64(layer: &Layer, name: &str) -> Option<u64> {
    layer.fields.iter().find(|f| f.name == name).and_then(|f| {
        match f.value {
            FieldValue::U64(v) => Some(v),
            _ => None,
        }
    })
}

fn has_field(layer: &Layer, name: &str) -> bool {
    layer.fields.iter().any(|f| f.name == name)
}

fn add_str_field(layer: &mut Layer, name: &str, label: &str, value: &str) {
    if has_field(layer, name) {
        return;
    }
    let protocol = layer.protocol.clone();
    layer.fields.push(Field {
        name: name.to_string(),
        label: label.to_string(),
        value: FieldValue::Str(value.to_string()),
        display: value.to_string(),
        protocol,
    });
}

fn annotate_eth(layer: &mut Layer) {
    let src = field_str(layer, "eth.src");
    let dst = field_str(layer, "eth.dst");
    if let Some(vendor) = src.as_deref().and_then(oui_vendor) {
        add_str_field(layer, "eth.src.vendor", "Source MAC Vendor", vendor);
    }
    if let Some(vendor) = dst.as_deref().and_then(oui_vendor) {
        add_str_field(layer, "eth.dst.vendor", "Destination MAC Vendor", vendor);
    }
}

fn resolve_hostname(
    addr: &str,
    scope: &str,
    dns_map: &BTreeMap<String, String>,
    resolver: &mut Option<ptr::PtrResolver>,
) -> Option<String> {
    if let Some(name) = dns_map.get(addr) {
        return Some(name.clone());
    }
    // Online PTR: opt-in, global unicast IPv4 only, cached per capture.
    if scope == "global" {
        if let Some(r) = resolver.as_mut() {
            return r.resolve(addr);
        }
    }
    None
}

fn annotate_ip(
    layer: &mut Layer,
    dns_map: &BTreeMap<String, String>,
    resolver: &mut Option<ptr::PtrResolver>,
) {
    let src = field_str(layer, "ip.src");
    let dst = field_str(layer, "ip.dst");
    if let Some(addr) = src {
        if let Ok(ip) = Ipv4Addr::from_str(&addr) {
            let scope = ipv4_scope(ip);
            add_str_field(layer, "ip.src.scope", "Source Address Scope", scope);
            if !has_field(layer, "ip.src.resolved") {
                if let Some(name) = resolve_hostname(&addr, scope, dns_map, resolver) {
                    add_str_field(layer, "ip.src.resolved", "Source Hostname", &name);
                }
            }
        }
    }
    if let Some(addr) = dst {
        if let Ok(ip) = Ipv4Addr::from_str(&addr) {
            let scope = ipv4_scope(ip);
            add_str_field(layer, "ip.dst.scope", "Destination Address Scope", scope);
            if !has_field(layer, "ip.dst.resolved") {
                if let Some(name) = resolve_hostname(&addr, scope, dns_map, resolver) {
                    add_str_field(layer, "ip.dst.resolved", "Destination Hostname", &name);
                }
            }
        }
    }
}

fn annotate_ipv6(layer: &mut Layer) {
    let src = field_str(layer, "ipv6.src");
    let dst = field_str(layer, "ipv6.dst");
    if let Some(addr) = src {
        if let Ok(ip) = Ipv6Addr::from_str(&addr) {
            let scope = ipv6_scope(ip);
            add_str_field(layer, "ipv6.src.scope", "Source Address Scope", scope);
        }
    }
    if let Some(addr) = dst {
        if let Ok(ip) = Ipv6Addr::from_str(&addr) {
            let scope = ipv6_scope(ip);
            add_str_field(layer, "ipv6.dst.scope", "Destination Address Scope", scope);
        }
    }
}

fn annotate_ports(layer: &mut Layer, proto: &str) {
    let srcport = field_u64(layer, &format!("{proto}.srcport"));
    let dstport = field_u64(layer, &format!("{proto}.dstport"));
    if let Some(p) = srcport {
        if let Ok(p16) = u16::try_from(p) {
            if let Some(svc) = service_name(p16) {
                add_str_field(
                    layer,
                    &format!("{proto}.srcport.service"),
                    "Source Port Service",
                    svc,
                );
            }
        }
    }
    if let Some(p) = dstport {
        if let Ok(p16) = u16::try_from(p) {
            if let Some(svc) = service_name(p16) {
                add_str_field(
                    layer,
                    &format!("{proto}.dstport.service"),
                    "Destination Port Service",
                    svc,
                );
            }
        }
    }
}
