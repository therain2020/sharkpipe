//! Tests for the name/context resolution post-pass (M13, `sharkpipe_core::names`).
//!
//! Synthetic frames are built via `Capture::from_raw` (which runs the full
//! post-pass chain including `names::annotate`), with `CaptureOptions::default()`
//! (`resolve == false`, so no online lookups ever run).

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::capture::{Capture, CaptureOptions};
use sharkpipe_core::names::{ipv4_scope, ipv6_scope, oui_vendor, service_name};
use sharkpipe_core::types::{FieldValue, Packet, RawFrame};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

// Known OUIs: VMware (00:50:56) and PCS Systemtechnik / VirtualBox (08:00:27).
const MAC_VMWARE: [u8; 6] = [0x00, 0x50, 0x56, 0x11, 0x22, 0x33];
const MAC_VBOX: [u8; 6] = [0x08, 0x00, 0x27, 0xaa, 0xbb, 0xcc];
const MAC_UNKNOWN: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;

const TCP_PSH_ACK: u8 = 0x18;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn raw(number: u32, data: Vec<u8>) -> RawFrame {
    let len = data.len() as u32;
    RawFrame {
        number,
        ts_sec: 1_700_000_000 + number as i64,
        ts_nsec: 0,
        captured_len: len,
        original_len: len,
        link_type: 1,
        interface_id: 0,
        data,
    }
}

fn capture(raws: Vec<RawFrame>) -> Capture {
    let cap = Capture::from_raw("names-tests".to_string(), raws);
    assert!(
        cap.invariants.ok,
        "invariants failed: {:#?}",
        cap.invariants.checks.iter().filter(|c| !c.ok).collect::<Vec<_>>()
    );
    cap
}

fn fstr(p: &Packet, name: &str) -> Option<String> {
    p.field(name).map(|f| match &f.value {
        FieldValue::Str(s) => s.clone(),
        other => panic!("field {} is not Str: {:?}", name, other),
    })
}

fn fdisp(p: &Packet, name: &str) -> Option<String> {
    p.display(name).map(|s| s.to_string())
}

// ---------------------------------------------------------------------------
// Frame builders
// ---------------------------------------------------------------------------

fn eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&dst);
    v.extend_from_slice(&src);
    v.extend_from_slice(&ethertype.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let mut v = vec![0u8; 20];
    v[0] = 0x45;
    v[2..4].copy_from_slice(&total.to_be_bytes());
    v[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    v[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    v[8] = 64;
    v[9] = proto;
    v[12..16].copy_from_slice(&src);
    v[16..20].copy_from_slice(&dst);
    let ck = internet_checksum(&v);
    v[10..12].copy_from_slice(&ck.to_be_bytes());
    let mut out = v;
    out.extend_from_slice(payload);
    out
}

fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, nxt: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 40];
    v[0] = 0x60;
    v[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    v[6] = nxt;
    v[7] = 64;
    v[8..24].copy_from_slice(&src.octets());
    v[24..40].copy_from_slice(&dst.octets());
    let mut out = v;
    out.extend_from_slice(payload);
    out
}

fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0]); // checksum 0 == not computed (unverified)
    v.extend_from_slice(payload);
    v
}

fn tcp(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&1000u32.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v.push(0x50); // data offset 5
    v.push(flags);
    v.extend_from_slice(&64240u16.to_be_bytes());
    v.extend_from_slice(&[0, 0]); // checksum placeholder (0 == unverified)
    v.extend_from_slice(&[0, 0]); // urgent pointer
    v.extend_from_slice(payload);
    v
}

fn eth_v4_udp(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    eth(
        dst_mac,
        src_mac,
        ETHERTYPE_IPV4,
        &ipv4(src, dst, 17, &udp(sport, dport, payload)),
    )
}

fn eth_v4_tcp(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    eth(
        dst_mac,
        src_mac,
        ETHERTYPE_IPV4,
        &ipv4(src, dst, 6, &tcp(sport, dport, TCP_PSH_ACK, payload)),
    )
}

fn eth_v6_udp(
    src: &str,
    dst: &str,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let s = Ipv6Addr::from_str(src).unwrap();
    let d = Ipv6Addr::from_str(dst).unwrap();
    eth(
        MAC_VBOX,
        MAC_VMWARE,
        ETHERTYPE_IPV6,
        &ipv6(s, d, 17, &udp(sport, dport, payload)),
    )
}

fn dns_name(name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for label in name.split('.') {
        v.push(label.len() as u8);
        v.extend_from_slice(label.as_bytes());
    }
    v.push(0);
    v
}

/// DNS response with one question and `ips.len()` A answers.
fn dns_a_response(id: u16, qname: &str, ips: &[[u8; 4]]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD, RA, rcode 0
    v.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    v.extend_from_slice(&(ips.len() as u16).to_be_bytes()); // ancount
    v.extend_from_slice(&[0, 0, 0, 0]); // nscount, arcount
    v.extend_from_slice(&dns_name(qname));
    v.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    v.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    for ip in ips {
        v.extend_from_slice(&[0xc0, 0x0c]); // owner name -> pointer to qname
        v.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        v.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        v.extend_from_slice(&60u32.to_be_bytes()); // TTL
        v.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        v.extend_from_slice(ip);
    }
    v
}

/// DNS response with a CNAME chain: qname -> cname, cname -> ip.
fn dns_cname_response(id: u16, qname: &str, cname: &str, ip: [u8; 4]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&0x8180u16.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    v.extend_from_slice(&2u16.to_be_bytes()); // ancount
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(&dns_name(qname));
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes());
    // Answer 1: CNAME owned by qname (pointer to offset 12).
    let cname_bytes = dns_name(cname);
    v.extend_from_slice(&[0xc0, 0x0c]);
    v.extend_from_slice(&5u16.to_be_bytes()); // TYPE CNAME
    v.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    v.extend_from_slice(&60u32.to_be_bytes());
    v.extend_from_slice(&(cname_bytes.len() as u16).to_be_bytes());
    v.extend_from_slice(&cname_bytes);
    // Answer 2: A owned by the CNAME target.
    v.extend_from_slice(&cname_bytes);
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(&60u32.to_be_bytes());
    v.extend_from_slice(&4u16.to_be_bytes());
    v.extend_from_slice(&ip);
    v
}

// ---------------------------------------------------------------------------
// (a) In-capture DNS mapping + scopes + filter integration
// ---------------------------------------------------------------------------

#[test]
fn dns_response_maps_ip_then_http_frame_resolves() {
    let raws = vec![
        // Frame 1: DNS response 8.8.8.8:53 -> 192.168.1.10:40000 example.com = 93.184.216.34
        raw(
            1,
            eth_v4_udp(
                MAC_VMWARE,
                MAC_VBOX,
                [8, 8, 8, 8],
                [192, 168, 1, 10],
                53,
                40000,
                &dns_a_response(0x1234, "example.com", &[[93, 184, 216, 34]]),
            ),
        ),
        // Frame 2: HTTP request from 192.168.1.10:40000 to 93.184.216.34:80
        raw(
            2,
            eth_v4_tcp(
                MAC_VMWARE,
                MAC_VBOX,
                [192, 168, 1, 10],
                [93, 184, 216, 34],
                40000,
                80,
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ),
        ),
    ];
    let cap = capture(raws);

    let f1 = cap.frame(1).unwrap();
    assert_eq!(fdisp(f1, "ip.src.scope").as_deref(), Some("global"));
    assert_eq!(fdisp(f1, "ip.dst.scope").as_deref(), Some("private"));
    // 8.8.8.8 and 192.168.1.10 are not answer values; nothing resolved.
    assert_eq!(fdisp(f1, "ip.src.resolved"), None);
    assert_eq!(fdisp(f1, "ip.dst.resolved"), None);

    let f2 = cap.frame(2).unwrap();
    assert_eq!(fdisp(f2, "ip.dst").as_deref(), Some("93.184.216.34"));
    assert_eq!(fstr(f2, "ip.dst.resolved").as_deref(), Some("example.com"));
    assert_eq!(fdisp(f2, "ip.dst.resolved").as_deref(), Some("example.com"));
    assert_eq!(fdisp(f2, "ip.src.resolved"), None);
    assert_eq!(fdisp(f2, "ip.src.scope").as_deref(), Some("private"));
    assert_eq!(fdisp(f2, "ip.dst.scope").as_deref(), Some("global"));

    // Fields are in the catalog, so the filter compiles and matches.
    assert_eq!(
        cap.filter("ip.dst.resolved == \"example.com\"").unwrap(),
        vec![2]
    );
    assert_eq!(
        cap.filter("ip.dst.scope == \"private\"").unwrap(),
        vec![1]
    );
    assert_eq!(
        cap.filter("ip.src.scope == \"private\"").unwrap(),
        vec![2]
    );
}

#[test]
fn dns_cname_chain_maps_to_queried_name_and_first_answer_wins() {
    let raws = vec![
        // www.example.com CNAME example.com, A 1.2.3.4
        raw(
            1,
            eth_v4_udp(
                MAC_VMWARE,
                MAC_VBOX,
                [8, 8, 8, 8],
                [10, 0, 0, 5],
                53,
                40001,
                &dns_cname_response(0x2222, "www.example.com", "example.com", [1, 2, 3, 4]),
            ),
        ),
        // Frame to 1.2.3.4 resolves to the queried name (not the CNAME target).
        raw(
            2,
            eth_v4_tcp(
                MAC_VMWARE,
                MAC_VBOX,
                [10, 0, 0, 5],
                [1, 2, 3, 4],
                50000,
                80,
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ),
        ),
        // Two responses for the same address: first one wins.
        raw(
            3,
            eth_v4_udp(
                MAC_VMWARE,
                MAC_VBOX,
                [8, 8, 8, 8],
                [10, 0, 0, 5],
                53,
                40002,
                &dns_a_response(0x3333, "first.test", &[[5, 6, 7, 8]]),
            ),
        ),
        raw(
            4,
            eth_v4_udp(
                MAC_VMWARE,
                MAC_VBOX,
                [8, 8, 8, 8],
                [10, 0, 0, 5],
                53,
                40003,
                &dns_a_response(0x4444, "second.test", &[[5, 6, 7, 8]]),
            ),
        ),
        raw(
            5,
            eth_v4_tcp(
                MAC_VMWARE,
                MAC_VBOX,
                [10, 0, 0, 5],
                [5, 6, 7, 8],
                50001,
                80,
                b"GET / HTTP/1.1\r\nHost: first.test\r\n\r\n",
            ),
        ),
    ];
    let cap = capture(raws);
    let f2 = cap.frame(2).unwrap();
    assert_eq!(fstr(f2, "ip.dst.resolved").as_deref(), Some("www.example.com"));
    assert_eq!(fdisp(f2, "ip.src.scope").as_deref(), Some("private"));
    assert_eq!(fdisp(f2, "ip.dst.scope").as_deref(), Some("global"));
    let f5 = cap.frame(5).unwrap();
    assert_eq!(fstr(f5, "ip.dst.resolved").as_deref(), Some("first.test"));
}

// ---------------------------------------------------------------------------
// (b) MAC OUI vendor lookup
// ---------------------------------------------------------------------------

#[test]
fn eth_vendor_annotations() {
    let raws = vec![
        // Known OUIs: src VMware, dst PCS Systemtechnik (VirtualBox).
        raw(
            1,
            eth_v4_udp(MAC_VMWARE, MAC_VBOX, [10, 0, 0, 1], [10, 0, 0, 2], 1000, 2000, b""),
        ),
        // Unknown locally-administered MACs: no vendor fields.
        raw(
            2,
            eth_v4_udp(MAC_UNKNOWN, MAC_UNKNOWN, [10, 0, 0, 1], [10, 0, 0, 2], 1000, 2000, b""),
        ),
    ];
    let cap = capture(raws);
    let f1 = cap.frame(1).unwrap();
    assert_eq!(fstr(f1, "eth.src.vendor").as_deref(), Some("VMware"));
    assert_eq!(fstr(f1, "eth.dst.vendor").as_deref(), Some("PCS Systemtechnik"));
    let f2 = cap.frame(2).unwrap();
    assert_eq!(fstr(f2, "eth.src.vendor"), None);
    assert_eq!(fstr(f2, "eth.dst.vendor"), None);

    // Lookup normalization: case-insensitive, tolerant of separators.
    assert_eq!(oui_vendor("00:50:56:aa:bb:cc"), Some("VMware"));
    assert_eq!(oui_vendor("00:50:56:AA:BB:CC"), Some("VMware"));
    assert_eq!(oui_vendor("00-50-56-aa-bb-cc"), Some("VMware"));
    assert_eq!(oui_vendor("005056aabbcc"), Some("VMware"));
    assert_eq!(oui_vendor("08:00:27:11:22:33"), Some("PCS Systemtechnik"));
    // Binary-search probes: first, middle and last table entries.
    assert_eq!(oui_vendor("00:00:0c:00:00:00"), Some("Cisco"));
    assert_eq!(oui_vendor("b8:27:eb:00:00:00"), Some("Raspberry Pi"));
    assert_eq!(oui_vendor("fc:f8:ae:00:00:00"), Some("Intel"));
    assert_eq!(oui_vendor("zz"), None);
    assert_eq!(oui_vendor(""), None);
    assert_eq!(oui_vendor("02:00:00:00:00:01"), None);

    assert_eq!(
        cap.filter("eth.src.vendor == \"VMware\"").unwrap(),
        vec![1]
    );
}

// ---------------------------------------------------------------------------
// (c) Port service names
// ---------------------------------------------------------------------------

#[test]
fn port_service_annotations() {
    let raws = vec![
        // TCP 51000 -> 443
        raw(
            1,
            eth_v4_tcp(MAC_VMWARE, MAC_VBOX, [10, 0, 0, 1], [93, 184, 216, 34], 51000, 443, b""),
        ),
        // TCP 51001 -> 5432
        raw(
            2,
            eth_v4_tcp(MAC_VMWARE, MAC_VBOX, [10, 0, 0, 1], [10, 0, 0, 2], 51001, 5432, b""),
        ),
        // UDP 40000 -> 53 (DNS query port)
        raw(
            3,
            eth_v4_udp(
                MAC_VMWARE,
                MAC_VBOX,
                [10, 0, 0, 1],
                [8, 8, 8, 8],
                40000,
                53,
                &dns_a_response(0x5555, "noop.test", &[]),
            ),
        ),
        // UDP 40001 -> 123 (NTP)
        raw(
            4,
            eth_v4_udp(MAC_VMWARE, MAC_VBOX, [10, 0, 0, 1], [10, 0, 0, 2], 40001, 123, b""),
        ),
        // TCP 443 -> 51002 (source port is the service port here)
        raw(
            5,
            eth_v4_tcp(MAC_VMWARE, MAC_VBOX, [93, 184, 216, 34], [10, 0, 0, 1], 443, 51002, b""),
        ),
    ];
    let cap = capture(raws);

    let f1 = cap.frame(1).unwrap();
    assert_eq!(fstr(f1, "tcp.dstport.service").as_deref(), Some("https"));
    assert_eq!(fstr(f1, "tcp.srcport.service"), None);

    let f2 = cap.frame(2).unwrap();
    assert_eq!(fstr(f2, "tcp.dstport.service").as_deref(), Some("postgresql"));
    assert_eq!(fstr(f2, "tcp.srcport.service"), None);

    let f3 = cap.frame(3).unwrap();
    assert_eq!(fstr(f3, "udp.dstport.service").as_deref(), Some("domain"));
    assert_eq!(fstr(f3, "udp.srcport.service"), None);

    let f4 = cap.frame(4).unwrap();
    assert_eq!(fstr(f4, "udp.dstport.service").as_deref(), Some("ntp"));

    let f5 = cap.frame(5).unwrap();
    assert_eq!(fstr(f5, "tcp.srcport.service").as_deref(), Some("https"));
    assert_eq!(fstr(f5, "tcp.dstport.service"), None);

    // Direct table probes: first, common and last entries + misses.
    assert_eq!(service_name(22), Some("ssh"));
    assert_eq!(service_name(25), Some("smtp"));
    assert_eq!(service_name(53), Some("domain"));
    assert_eq!(service_name(80), Some("http"));
    assert_eq!(service_name(443), Some("https"));
    assert_eq!(service_name(3306), Some("mysql"));
    assert_eq!(service_name(3389), Some("ms-wbt-server"));
    assert_eq!(service_name(6379), Some("redis"));
    assert_eq!(service_name(8080), Some("http-alt"));
    assert_eq!(service_name(8443), Some("https-alt"));
    assert_eq!(service_name(7), Some("echo"));
    assert_eq!(service_name(27017), Some("mongod"));
    assert_eq!(service_name(1), None);
    assert_eq!(service_name(65535), None);

    assert_eq!(
        cap.filter("tcp.dstport.service == \"https\"").unwrap(),
        vec![1]
    );
}

// ---------------------------------------------------------------------------
// (d) IPv6 scopes
// ---------------------------------------------------------------------------

#[test]
fn ipv6_scope_classification() {
    let scope = |s: &str| ipv6_scope(Ipv6Addr::from_str(s).unwrap());
    assert_eq!(scope("::1"), "loopback");
    assert_eq!(scope("fe80::1"), "link_local");
    assert_eq!(scope("fe80:0:0:0:0:0:0:1"), "link_local"); // uncompressed form used by ipv6_str
    assert_eq!(scope("fc00::1"), "private");
    assert_eq!(scope("fd12:3456:789a::1"), "private");
    assert_eq!(scope("fec0::1"), "private"); // deprecated site-local treated as private
    assert_eq!(scope("ff02::1"), "multicast");
    assert_eq!(scope("ff00::"), "multicast");
    assert_eq!(scope("::"), "reserved");
    assert_eq!(scope("100::1"), "reserved");
    // Documentation prefix: deliberately classified as `reserved` (not routable).
    assert_eq!(scope("2001:db8::1"), "reserved");
    assert_eq!(scope("2001:4860:4860::8888"), "global");
    assert_eq!(scope("2606:4700:4700::1111"), "global");
    assert_eq!(scope("2400:cb00::1"), "global");
    // IPv4-mapped addresses inherit the embedded IPv4 scope.
    assert_eq!(scope("::ffff:10.0.0.1"), "private");
    assert_eq!(scope("::ffff:127.0.0.1"), "loopback");
    assert_eq!(scope("::ffff:8.8.8.8"), "global");
    assert_eq!(scope("::ffff:224.0.0.1"), "multicast");
}

#[test]
fn ipv6_layer_scope_fields() {
    let raws = vec![
        raw(1, eth_v6_udp("fe80::1", "fd00::2", 12345, 123, b"")),
        raw(2, eth_v6_udp("2001:4860:4860::8888", "2001:db8::1", 12345, 546, b"")),
    ];
    let cap = capture(raws);
    let f1 = cap.frame(1).unwrap();
    assert_eq!(fdisp(f1, "ipv6.src.scope").as_deref(), Some("link_local"));
    assert_eq!(fdisp(f1, "ipv6.dst.scope").as_deref(), Some("private"));
    let f2 = cap.frame(2).unwrap();
    assert_eq!(fdisp(f2, "ipv6.src.scope").as_deref(), Some("global"));
    assert_eq!(fdisp(f2, "ipv6.dst.scope").as_deref(), Some("reserved"));
    // IPv6 frames never get ip.* resolved fields (no contract for them).
    assert_eq!(fdisp(f2, "ipv6.src.resolved"), None);
    assert_eq!(
        cap.filter("ipv6.src.scope == \"link_local\"").unwrap(),
        vec![1]
    );
}

// ---------------------------------------------------------------------------
// IPv4 scope classification
// ---------------------------------------------------------------------------

#[test]
fn ipv4_scope_classification() {
    let scope = |s: &str| ipv4_scope(Ipv4Addr::from_str(s).unwrap());
    assert_eq!(scope("127.0.0.1"), "loopback");
    assert_eq!(scope("127.255.255.254"), "loopback");
    assert_eq!(scope("169.254.1.2"), "link_local");
    assert_eq!(scope("224.0.0.1"), "multicast");
    assert_eq!(scope("239.255.255.250"), "multicast");
    assert_eq!(scope("255.255.255.255"), "broadcast");
    assert_eq!(scope("10.0.0.1"), "private");
    assert_eq!(scope("172.16.0.1"), "private");
    assert_eq!(scope("172.31.255.255"), "private");
    assert_eq!(scope("192.168.0.1"), "private");
    assert_eq!(scope("172.15.0.1"), "global");
    assert_eq!(scope("172.32.0.1"), "global");
    assert_eq!(scope("192.169.0.1"), "global");
    assert_eq!(scope("0.0.0.0"), "reserved");
    assert_eq!(scope("100.64.0.1"), "reserved");
    assert_eq!(scope("100.127.255.255"), "reserved");
    assert_eq!(scope("100.128.0.1"), "global");
    assert_eq!(scope("192.0.2.1"), "reserved");
    assert_eq!(scope("198.18.0.1"), "reserved");
    assert_eq!(scope("198.19.255.255"), "reserved");
    assert_eq!(scope("198.51.100.1"), "reserved");
    assert_eq!(scope("203.0.113.1"), "reserved");
    assert_eq!(scope("240.0.0.1"), "reserved");
    assert_eq!(scope("8.8.8.8"), "global");
    assert_eq!(scope("93.184.216.34"), "global");
    assert_eq!(scope("1.1.1.1"), "global");
}

// ---------------------------------------------------------------------------
// (e) Determinism + idempotency
// ---------------------------------------------------------------------------

fn field_dump(frames: &[Packet]) -> String {
    let mut out = String::new();
    for p in frames {
        for l in &p.layers {
            out.push_str(&format!("{} {} {}|", p.meta.number, l.protocol, l.name));
            for f in &l.fields {
                out.push_str(&format!("{}={};", f.name, f.display));
            }
            out.push('\n');
        }
    }
    out
}

fn determinism_raws() -> Vec<RawFrame> {
    vec![
        raw(
            1,
            eth_v4_udp(
                MAC_VMWARE,
                MAC_VBOX,
                [8, 8, 8, 8],
                [192, 168, 1, 10],
                53,
                40000,
                &dns_a_response(0x7777, "det.example", &[[93, 184, 216, 34]]),
            ),
        ),
        raw(
            2,
            eth_v4_tcp(
                MAC_VMWARE,
                MAC_VBOX,
                [192, 168, 1, 10],
                [93, 184, 216, 34],
                40000,
                443,
                b"hello",
            ),
        ),
        raw(3, eth_v6_udp("fe80::1", "ff02::1", 5353, 5353, b"")),
    ]
}

#[test]
fn deterministic_and_idempotent() {
    let c1 = capture(determinism_raws());
    let c2 = capture(determinism_raws());

    let d1 = field_dump(&c1.frames);
    let d2 = field_dump(&c2.frames);
    assert_eq!(d1, d2, "two runs on identical input must produce identical fields");

    for (a, b) in c1.frames.iter().zip(c2.frames.iter()) {
        assert_eq!(
            serde_json::to_string(a).unwrap(),
            serde_json::to_string(b).unwrap()
        );
    }
    // Sanity: annotation actually happened.
    assert!(d1.contains("ip.dst.resolved=det.example"));
    assert!(d1.contains("eth.src.vendor=VMware"));
    assert!(d1.contains("tcp.dstport.service=https"));

    // Idempotency: re-running annotate on already-annotated frames adds nothing.
    let mut frames = c1.frames.clone();
    let before = field_dump(&frames);
    sharkpipe_core::names::annotate(&mut frames, &CaptureOptions::default());
    assert_eq!(before, field_dump(&frames), "annotate must be idempotent");
}

// ---------------------------------------------------------------------------
// (f) No panics on weird inputs, (g) invariants
// ---------------------------------------------------------------------------

#[test]
fn weird_inputs_never_panic() {
    // Eth header claiming IPv4 with no payload (truncated IP).
    let zero_ipv4 = eth(MAC_UNKNOWN, MAC_UNKNOWN, ETHERTYPE_IPV4, &[]);
    let raws = vec![
        raw(1, vec![]),                                   // empty frame
        raw(2, vec![0xde, 0xad, 0xbe]),                   // 3 garbage bytes
        raw(3, zero_ipv4),                                // eth + truncated IPv4
        raw(4, eth(MAC_UNKNOWN, MAC_UNKNOWN, 0x88b5, &[])), // unknown ethertype, no payload
        raw(5, vec![0xff; 300]),                          // random-ish garbage
        raw(6, eth_v6_udp("::", "::", 0, 0, b"")),        // all-zero IPv6 addrs, port 0
        raw(7, eth_v4_udp(MAC_VMWARE, MAC_VBOX, [255, 255, 255, 255], [0, 0, 0, 0], 0, 0, b"")),
        raw(
            8,
            eth_v4_udp(
                MAC_VMWARE,
                MAC_VBOX,
                [8, 8, 8, 8],
                [10, 0, 0, 1],
                53,
                53,
                &dns_a_response(0x8888, "", &[[0, 0, 0, 0]]),
            ),
        ),
    ];
    let cap = capture(raws);
    let f6 = cap.frame(6).unwrap();
    assert_eq!(fdisp(f6, "ipv6.src.scope").as_deref(), Some("reserved"));
    assert_eq!(fdisp(f6, "ipv6.dst.scope").as_deref(), Some("reserved"));
    let f7 = cap.frame(7).unwrap();
    assert_eq!(fdisp(f7, "ip.src.scope").as_deref(), Some("broadcast"));
    assert_eq!(fdisp(f7, "ip.dst.scope").as_deref(), Some("reserved"));
    // Filtering on annotation fields over all frames must not panic either.
    let matched = cap.filter("ip.src.scope == \"broadcast\"").unwrap();
    assert_eq!(matched, vec![7]);
}

#[test]
fn annotate_on_handcrafted_packet_without_layers_is_safe() {
    // A capture built from frames where annotate sees layers with missing fields.
    let raws = vec![raw(1, vec![0u8; 14])];
    let mut cap = capture(raws);
    // Strip the eth fields to simulate a layer that lacks eth.src/eth.dst.
    for l in cap.frames[0].layers.iter_mut() {
        if l.protocol == "eth" {
            l.fields.clear();
        }
    }
    sharkpipe_core::names::annotate(&mut cap.frames, &CaptureOptions::default());
    assert!(cap.frames[0]
        .layers
        .iter()
        .find(|l| l.protocol == "eth")
        .unwrap()
        .fields
        .is_empty());
}
