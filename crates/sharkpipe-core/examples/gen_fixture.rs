//! Generate a deterministic synthetic pcapng fixture for demos and benchmarks.
//!
//! Usage: cargo run --example gen_fixture -- [out.pcapng] [cycles]
//!        cargo run --example gen_fixture -- [out.pcapng] --frames N
//!
//! Each cycle emits 25 frames (26 every 10th cycle with the extra TCP RST), so
//! `--frames 100000` targets ~100k frames deterministically (4000 cycles →
//! 100,400 frames).
//!
//! Per-cycle content: ARP request/reply, DHCP Discover, an HTTP/1.1 GET with
//! `Authorization: Basic` (plus a retransmitted copy), a zero-window ACK from
//! the server, the 200 OK response, FIN/FIN-ACK, DNS query/response for
//! `example.com`, a DNS query/NXDOMAIN pair for `missing.example.com`, a TLS
//! 1.2/1.3 ClientHello with SNI + ALPN (JA3) over TCP/443, ICMP echo
//! request/reply, an ICMP destination-unreachable (port unreachable), NTP
//! request/response, and (every 10th cycle) a TCP RST.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::pcap::write_pcapng;
use sharkpipe_core::types::RawFrame;

struct Builder {
    frames: Vec<RawFrame>,
    ts_sec: i64,
    ts_nsec: u32,
}

impl Builder {
    fn new() -> Self {
        Builder {
            frames: Vec::new(),
            ts_sec: 1_700_000_000,
            ts_nsec: 0,
        }
    }
    fn tick(&mut self, ms: u32) {
        self.ts_nsec += ms * 1_000_000;
        while self.ts_nsec >= 1_000_000_000 {
            self.ts_nsec -= 1_000_000_000;
            self.ts_sec += 1;
        }
    }
    fn push(&mut self, data: Vec<u8>, ms: u32) {
        self.tick(ms);
        let n = data.len() as u32;
        self.frames.push(RawFrame {
            number: self.frames.len() as u32 + 1,
            ts_sec: self.ts_sec,
            ts_nsec: self.ts_nsec,
            captured_len: n,
            original_len: n,
            link_type: 1,
            interface_id: 0,
            data,
        });
    }
}

fn eth(dst: [u8; 6], src: [u8; 6], etype: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(14 + payload.len());
    v.extend_from_slice(&dst);
    v.extend_from_slice(&src);
    v.extend_from_slice(&etype.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8], id: u16) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let mut v = Vec::with_capacity(total as usize);
    v.push(0x45);
    v.push(0);
    v.extend_from_slice(&total.to_be_bytes());
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    v.push(64);
    v.push(proto);
    v.extend_from_slice(&[0, 0]); // checksum placeholder
    v.extend_from_slice(&src);
    v.extend_from_slice(&dst);
    let csum = internet_checksum(&v[0..20]);
    v[10..12].copy_from_slice(&csum.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn tcp_pseudo(src: [u8; 4], dst: [u8; 4], tcp_len: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(12);
    v.extend_from_slice(&src);
    v.extend_from_slice(&dst);
    v.push(0);
    v.push(6);
    v.extend_from_slice(&tcp_len.to_be_bytes());
    v
}

fn tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = (20 + payload.len()) as u16;
    let mut v = Vec::with_capacity(tcp_len as usize);
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(&ack.to_be_bytes());
    v.push(0x50); // data offset 5
    v.push(flags);
    v.extend_from_slice(&window.to_be_bytes());
    v.extend_from_slice(&[0, 0]); // checksum
    v.extend_from_slice(&[0, 0]); // urgent
    v.extend_from_slice(payload);
    let mut csum_data = tcp_pseudo(src_ip, dst_ip, tcp_len);
    csum_data.extend_from_slice(&v);
    let csum = internet_checksum(&csum_data);
    v[16..18].copy_from_slice(&csum.to_be_bytes());
    v
}

fn udp(src_ip: [u8; 4], dst_ip: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut v = Vec::with_capacity(len as usize);
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&len.to_be_bytes());
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(payload);
    let mut csum_data = Vec::new();
    csum_data.extend_from_slice(&src_ip);
    csum_data.extend_from_slice(&dst_ip);
    csum_data.push(0);
    csum_data.push(17);
    csum_data.extend_from_slice(&len.to_be_bytes());
    csum_data.extend_from_slice(&v);
    let mut csum = internet_checksum(&csum_data);
    if csum == 0 {
        csum = 0xffff;
    }
    v[6..8].copy_from_slice(&csum.to_be_bytes());
    v
}

fn icmp_echo(id: u16, seq: u16, request: bool) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(if request { 8 } else { 0 });
    v.push(0);
    v.extend_from_slice(&[0, 0]); // checksum
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(b"sharkpipe-ping");
    let csum = internet_checksum(&v);
    v[2..4].copy_from_slice(&csum.to_be_bytes());
    v
}

/// ICMP destination unreachable (type 3, code 3 = port unreachable) quoting
/// the first 28 bytes (IPv4 header + 8 bytes) of the original datagram.
fn icmp_port_unreachable(original: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(3); // destination unreachable
    v.push(3); // port unreachable
    v.extend_from_slice(&[0, 0]); // checksum
    v.extend_from_slice(&[0, 0, 0, 0]); // unused
    let quote = original.len().min(28);
    v.extend_from_slice(&original[..quote]);
    let csum = internet_checksum(&v);
    v[2..4].copy_from_slice(&csum.to_be_bytes());
    v
}

fn dns_name(name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        v.push(label.len() as u8);
        v.extend_from_slice(label.as_bytes());
    }
    v.push(0);
    v
}

fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    v.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&dns_name(name));
    v.extend_from_slice(&qtype.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes()); // IN
    v
}

fn dns_response(id: u16, name: &str, a: [u8; 4], ttl: u32) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&0x8180u16.to_be_bytes()); // QR|RD|RA
    v.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    v.extend_from_slice(&1u16.to_be_bytes()); // ancount
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&dns_name(name));
    v.extend_from_slice(&1u16.to_be_bytes()); // A
    v.extend_from_slice(&1u16.to_be_bytes()); // IN
    // answer: pointer to offset 12
    v.extend_from_slice(&[0xc0, 0x0c]);
    v.extend_from_slice(&1u16.to_be_bytes()); // A
    v.extend_from_slice(&1u16.to_be_bytes()); // IN
    v.extend_from_slice(&ttl.to_be_bytes());
    v.extend_from_slice(&4u16.to_be_bytes());
    v.extend_from_slice(&a);
    v
}

/// DNS response with no answer records and a non-zero `rcode` (3 = NXDOMAIN,
/// 2 = SERVFAIL).
fn dns_error_response(id: u16, name: &str, rcode: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&(0x8180u16 | (rcode & 0x000f)).to_be_bytes()); // QR|RD|RA|rcode
    v.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    v.extend_from_slice(&0u16.to_be_bytes()); // ancount
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&dns_name(name));
    v.extend_from_slice(&1u16.to_be_bytes()); // A
    v.extend_from_slice(&1u16.to_be_bytes()); // IN
    v
}

fn tls_client_hello(sni: &str) -> Vec<u8> {
    // Handshake body
    let mut hs = Vec::new();
    hs.extend_from_slice(&0x0303u16.to_be_bytes()); // client_version
    hs.extend_from_slice(&[0x11; 32]); // random
    hs.push(0); // session id len
    // cipher suites: 3 suites (TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, ECDHE_RSA_AES128_GCM_SHA256)
    let ciphers: [u16; 3] = [0x1301, 0x1302, 0xc02f];
    hs.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        hs.extend_from_slice(&c.to_be_bytes());
    }
    hs.push(1); // compression methods len
    hs.push(0); // null
    // extensions
    let mut ext = Vec::new();
    // SNI
    let sni_bytes = sni.as_bytes();
    let mut sni_ext = Vec::new();
    let list_len = (3 + sni_bytes.len()) as u16;
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0); // host_name
    sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni_ext);
    // supported_groups (x25519, secp256r1)
    let groups: [u16; 2] = [0x001d, 0x0017];
    ext.extend_from_slice(&0x000au16.to_be_bytes());
    ext.extend_from_slice(&((2 + groups.len() * 2) as u16).to_be_bytes());
    ext.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        ext.extend_from_slice(&g.to_be_bytes());
    }
    // ec point formats (uncompressed)
    ext.extend_from_slice(&0x000bu16.to_be_bytes());
    ext.extend_from_slice(&2u16.to_be_bytes());
    ext.push(1);
    ext.push(0);
    // ALPN h2, http/1.1
    let protos: [&[u8]; 2] = [b"h2", b"http/1.1"];
    let mut alpn = Vec::new();
    for p in protos {
        alpn.push(p.len() as u8);
        alpn.extend_from_slice(p);
    }
    ext.extend_from_slice(&0x0010u16.to_be_bytes());
    ext.extend_from_slice(&((2 + alpn.len()) as u16).to_be_bytes());
    ext.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    ext.extend_from_slice(&alpn);
    // supported_versions (0x0304, 0x0303)
    ext.extend_from_slice(&0x002bu16.to_be_bytes());
    ext.extend_from_slice(&5u16.to_be_bytes());
    ext.push(4);
    ext.extend_from_slice(&0x0304u16.to_be_bytes());
    ext.extend_from_slice(&0x0303u16.to_be_bytes());
    hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    hs.extend_from_slice(&ext);

    // Handshake header
    let mut handshake = Vec::new();
    handshake.push(1); // ClientHello
    handshake.push(((hs.len() >> 16) & 0xff) as u8);
    handshake.push(((hs.len() >> 8) & 0xff) as u8);
    handshake.push((hs.len() & 0xff) as u8);
    handshake.extend_from_slice(&hs);

    // Record header: handshake(22), TLS 1.0(0x0301) legacy record version
    let mut rec = Vec::new();
    rec.push(22);
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    rec.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    rec.extend_from_slice(&handshake);
    rec
}

fn tls_app_data(len: usize) -> Vec<u8> {
    let mut rec = Vec::new();
    rec.push(23);
    rec.extend_from_slice(&0x0303u16.to_be_bytes());
    rec.extend_from_slice(&(len as u16).to_be_bytes());
    rec.extend((0..len).map(|i| (i * 7 + 3) as u8));
    rec
}

fn ntp_packet(mode: u8, stratum: u8) -> Vec<u8> {
    let mut v = vec![0u8; 48];
    v[0] = (4 << 3) | (mode & 7); // version 4
    v[1] = stratum;
    v[2] = 6; // poll
    v[3] = 0xec; // precision (-20)
    v[4..8].copy_from_slice(&0x0000_0100u32.to_be_bytes());
    v[8..12].copy_from_slice(&0x0000_0200u32.to_be_bytes());
    v[12..16].copy_from_slice(b"GPS\0");
    v[16..24].copy_from_slice(&0xe9a3_0000_0000_0000u64.to_be_bytes());
    v[24..32].copy_from_slice(&0xe9a3_0000_0000_0000u64.to_be_bytes());
    v[32..40].copy_from_slice(&0xe9a3_0000_0000_0000u64.to_be_bytes());
    v[40..48].copy_from_slice(&0xe9a3_0000_0000_0000u64.to_be_bytes());
    v
}

fn dhcp_discover(mac: [u8; 6], hostname: &str) -> Vec<u8> {
    let mut v = vec![0u8; 236];
    v[0] = 1; // bootrequest
    v[1] = 1; // ethernet
    v[2] = 6; // hlen
    v[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes()); // xid
    v[24..28].copy_from_slice(&[192, 168, 1, 50]); // ciaddr
    v[28..34].copy_from_slice(&mac); // chaddr
    v.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]); // magic cookie
    // option 53 = Discover
    v.extend_from_slice(&[53, 1, 1]);
    // option 12 hostname
    v.push(12);
    v.push(hostname.len() as u8);
    v.extend_from_slice(hostname.as_bytes());
    // option 50 requested IP
    v.extend_from_slice(&[50, 4, 192, 168, 1, 100]);
    // option 51 lease time
    v.extend_from_slice(&[51, 4, 0, 0, 0x0e, 0x10]);
    // option 54 server id
    v.extend_from_slice(&[54, 4, 192, 168, 1, 1]);
    v.push(255);
    v
}

/// Average frames emitted per cycle (25, plus one periodic RST every 10th).
const FRAMES_PER_CYCLE: usize = 25;

/// Generate the deterministic fixture frames for `cycles` cycles.
///
/// Reusable from tests (`#[path = ...] mod gen_fixture`) for benchmarks.
pub fn generate(cycles: usize) -> Vec<RawFrame> {
    let client_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let server_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    let client_ip = [192, 168, 1, 10];
    let server_ip = [192, 168, 1, 20];
    let dns_ip = [8, 8, 8, 8];
    let mut b = Builder::new();
    let mut ip_id: u16 = 1;

    for i in 0..cycles {
        let cport = 40000 + (i as u16 % 20000);
        let seq0 = 1000u32.wrapping_add(i as u32 * 1000);

        // ARP request + reply
        let mut arp_req = Vec::new();
        arp_req.extend_from_slice(&1u16.to_be_bytes());
        arp_req.extend_from_slice(&0x0800u16.to_be_bytes());
        arp_req.push(6);
        arp_req.push(4);
        arp_req.extend_from_slice(&1u16.to_be_bytes()); // request
        arp_req.extend_from_slice(&client_mac);
        arp_req.extend_from_slice(&client_ip);
        arp_req.extend_from_slice(&[0; 6]);
        arp_req.extend_from_slice(&server_ip);
        b.push(
            eth([0xff; 6], client_mac, 0x0806, &arp_req),
            1,
        );
        let mut arp_rep = Vec::new();
        arp_rep.extend_from_slice(&1u16.to_be_bytes());
        arp_rep.extend_from_slice(&0x0800u16.to_be_bytes());
        arp_rep.push(6);
        arp_rep.push(4);
        arp_rep.extend_from_slice(&2u16.to_be_bytes()); // reply
        arp_rep.extend_from_slice(&server_mac);
        arp_rep.extend_from_slice(&server_ip);
        arp_rep.extend_from_slice(&client_mac);
        arp_rep.extend_from_slice(&client_ip);
        b.push(eth(client_mac, server_mac, 0x0806, &arp_rep), 1);

        // DHCP discover
        let dhcp = dhcp_discover(client_mac, "agent-host");
        let udp_pkt = udp([0, 0, 0, 0], [255, 255, 255, 255], 68, 67, &dhcp);
        b.push(
            eth(
                [0xff; 6],
                client_mac,
                0x0800,
                &ipv4([0, 0, 0, 0], [255, 255, 255, 255], 17, &udp_pkt, ip_id),
            ),
            2,
        );
        ip_id = ip_id.wrapping_add(1);

        // TCP handshake + HTTP GET / + 200 OK
        let syn = tcp(client_ip, server_ip, cport, 80, seq0, 0, 0x02, 64240, &[]);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 6, &syn, ip_id)),
            3,
        );
        ip_id = ip_id.wrapping_add(1);
        let synack = tcp(server_ip, client_ip, 80, cport, 9000, seq0 + 1, 0x12, 65535, &[]);
        b.push(
            eth(client_mac, server_mac, 0x0800, &ipv4(server_ip, client_ip, 6, &synack, ip_id)),
            3,
        );
        ip_id = ip_id.wrapping_add(1);
        let ack = tcp(client_ip, server_ip, cport, 80, seq0 + 1, 9001, 0x10, 64240, &[]);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 6, &ack, ip_id)),
            1,
        );
        ip_id = ip_id.wrapping_add(1);
        // Cleartext HTTP/1.1 GET with Basic credentials (obviously fake:
        // base64("demo:demo")) so `http_cleartext` and `http_basic_auth` fire.
        let get = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: sharkpipe-fixture/1.0\r\nAuthorization: Basic ZGVtbzpkZW1v\r\nAccept: */*\r\n\r\n";
        let get_seg = tcp(client_ip, server_ip, cport, 80, seq0 + 1, 9001, 0x18, 64240, get);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 6, &get_seg, ip_id)),
            2,
        );
        ip_id = ip_id.wrapping_add(1);
        // Retransmitted copy of the GET (same seq, same bytes) -> tcp_retransmission.
        let get_retrans = tcp(client_ip, server_ip, cport, 80, seq0 + 1, 9001, 0x18, 64240, get);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 6, &get_retrans, ip_id)),
            40,
        );
        ip_id = ip_id.wrapping_add(1);
        // Server ACK advertising a zero window -> tcp_zero_window.
        let zw = tcp(
            server_ip,
            client_ip,
            80,
            cport,
            9001,
            seq0 + 1 + get.len() as u32,
            0x10,
            0,
            &[],
        );
        b.push(
            eth(client_mac, server_mac, 0x0800, &ipv4(server_ip, client_ip, 6, &zw, ip_id)),
            1,
        );
        ip_id = ip_id.wrapping_add(1);
        let body = format!("<html><body>hello sharkpipe {}</body></html>", i);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let resp_seg = tcp(
            server_ip,
            client_ip,
            80,
            cport,
            9001,
            seq0 + 1 + get.len() as u32,
            0x18,
            65535,
            resp.as_bytes(),
        );
        b.push(
            eth(client_mac, server_mac, 0x0800, &ipv4(server_ip, client_ip, 6, &resp_seg, ip_id)),
            2,
        );
        ip_id = ip_id.wrapping_add(1);
        let fin1 = tcp(client_ip, server_ip, cport, 80, seq0 + 1 + get.len() as u32, 9001 + resp.len() as u32, 0x11, 64240, &[]);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 6, &fin1, ip_id)),
            1,
        );
        ip_id = ip_id.wrapping_add(1);
        let fin2 = tcp(server_ip, client_ip, 80, cport, 9001 + resp.len() as u32, seq0 + 2 + get.len() as u32, 0x11, 65535, &[]);
        b.push(
            eth(client_mac, server_mac, 0x0800, &ipv4(server_ip, client_ip, 6, &fin2, ip_id)),
            1,
        );
        ip_id = ip_id.wrapping_add(1);

        // DNS query + response
        let qid = 0x1000 + i as u16;
        let q = dns_query(qid, "example.com", 1);
        let udp_q = udp(client_ip, dns_ip, 51000 + (i as u16 % 1000), 53, &q);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, dns_ip, 17, &udp_q, ip_id)),
            3,
        );
        ip_id = ip_id.wrapping_add(1);
        let r = dns_response(qid, "example.com", [93, 184, 216, 34], 300);
        let udp_r = udp(dns_ip, client_ip, 53, 51000 + (i as u16 % 1000), &r);
        b.push(
            eth(client_mac, server_mac, 0x0800, &ipv4(dns_ip, client_ip, 17, &udp_r, ip_id)),
            4,
        );
        ip_id = ip_id.wrapping_add(1);

        // DNS query for a missing name + NXDOMAIN response -> dns_nxdomain.
        let nxid = 0x2000 + i as u16;
        let nxport = 52000 + (i as u16 % 1000);
        let nxq = dns_query(nxid, "missing.example.com", 1);
        let udp_nxq = udp(client_ip, dns_ip, nxport, 53, &nxq);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, dns_ip, 17, &udp_nxq, ip_id)),
            3,
        );
        ip_id = ip_id.wrapping_add(1);
        let nxr = dns_error_response(nxid, "missing.example.com", 3);
        let udp_nxr = udp(dns_ip, client_ip, 53, nxport, &nxr);
        b.push(
            eth(client_mac, server_mac, 0x0800, &ipv4(dns_ip, client_ip, 17, &udp_nxr, ip_id)),
            3,
        );
        ip_id = ip_id.wrapping_add(1);

        // TLS ClientHello over TCP 443
        let tport = 45000 + (i as u16 % 15000);
        let tseq = 5000u32.wrapping_add(i as u32 * 500);
        let syn443 = tcp(client_ip, server_ip, tport, 443, tseq, 0, 0x02, 64240, &[]);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 6, &syn443, ip_id)),
            2,
        );
        ip_id = ip_id.wrapping_add(1);
        let synack443 = tcp(server_ip, client_ip, 443, tport, 7000, tseq + 1, 0x12, 65535, &[]);
        b.push(
            eth(client_mac, server_mac, 0x0800, &ipv4(server_ip, client_ip, 6, &synack443, ip_id)),
            2,
        );
        ip_id = ip_id.wrapping_add(1);
        let ch = tls_client_hello("api.example.com");
        let ch_seg = tcp(client_ip, server_ip, tport, 443, tseq + 1, 7001, 0x18, 64240, &ch);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 6, &ch_seg, ip_id)),
            3,
        );
        ip_id = ip_id.wrapping_add(1);
        let app = tls_app_data(64);
        let app_seg = tcp(server_ip, client_ip, 443, tport, 7001, tseq + 1 + ch.len() as u32, 0x18, 65535, &app);
        b.push(
            eth(client_mac, server_mac, 0x0800, &ipv4(server_ip, client_ip, 6, &app_seg, ip_id)),
            3,
        );
        ip_id = ip_id.wrapping_add(1);

        // ICMP echo request/reply
        let req = icmp_echo(0x0001, i as u16, true);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 1, &req, ip_id)),
            1,
        );
        ip_id = ip_id.wrapping_add(1);
        let rep = icmp_echo(0x0001, i as u16, false);
        b.push(
            eth(client_mac, server_mac, 0x0800, &ipv4(server_ip, client_ip, 1, &rep, ip_id)),
            1,
        );
        ip_id = ip_id.wrapping_add(1);

        // ICMP port unreachable quoting a UDP probe -> icmp_unreachable.
        let probe_sport = 53000 + (i as u16 % 1000);
        let probe_udp = udp(client_ip, server_ip, probe_sport, 33434, &[0xaa; 8]);
        let probe_ip = ipv4(client_ip, server_ip, 17, &probe_udp, ip_id);
        ip_id = ip_id.wrapping_add(1);
        let unreach = icmp_port_unreachable(&probe_ip);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(server_ip, client_ip, 1, &unreach, ip_id)),
            1,
        );
        ip_id = ip_id.wrapping_add(1);

        // NTP request/response
        let ntp_req = ntp_packet(3, 0);
        let udp_req = udp(client_ip, server_ip, 123, 123, &ntp_req);
        b.push(
            eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 17, &udp_req, ip_id)),
            1,
        );
        ip_id = ip_id.wrapping_add(1);
        let ntp_resp = ntp_packet(4, 2);
        let udp_resp = udp(server_ip, client_ip, 123, 123, &ntp_resp);
        b.push(
            eth(client_mac, server_mac, 0x0800, &ipv4(server_ip, client_ip, 17, &udp_resp, ip_id)),
            1,
        );
        ip_id = ip_id.wrapping_add(1);

        // occasional TCP RST|ACK to exercise findings
        if i % 10 == 0 {
            let rst = tcp(client_ip, server_ip, cport, 80, seq0 + 100, 9001, 0x14, 65535, &[]);
            b.push(
                eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 6, &rst, ip_id)),
                1,
            );
            ip_id = ip_id.wrapping_add(1);
        }
    }

    b.frames
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "demo.pcapng".to_string());
    // `--frames N` targets ~N frames (cycles = ceil(N / 20)); otherwise the
    // positional argument is a cycle count.
    let cycles: usize = if args.get(2).map(|s| s.as_str()) == Some("--frames") {
        let target: usize = args
            .get(3)
            .and_then(|s| s.parse().ok())
            .unwrap_or(50 * FRAMES_PER_CYCLE);
        target.div_ceil(FRAMES_PER_CYCLE).max(1)
    } else {
        args.get(2)
            .and_then(|s| s.parse().ok())
            .unwrap_or(50)
    };

    let frames = generate(cycles);
    let bytes = write_pcapng(&frames);
    std::fs::write(&out, &bytes).expect("write fixture");
    println!(
        "wrote {} frames ({} bytes, {} cycles) to {}",
        frames.len(),
        bytes.len(),
        cycles,
        out
    );
}
