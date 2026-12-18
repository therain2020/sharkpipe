#[derive(Debug, Clone, Copy)]
pub struct FieldDef {
    pub name: &'static str,
    pub kind: &'static str,
    pub desc: &'static str,
}

pub struct ProtocolDef {
    pub abbrev: &'static str,
    pub name: &'static str,
    pub fields: &'static [FieldDef],
}

const fn f(name: &'static str, kind: &'static str, desc: &'static str) -> FieldDef {
    FieldDef { name, kind, desc }
}

pub const FRAME_FIELDS: &[FieldDef] = &[
    f("frame.number", "u64", "Frame number (1-based)"),
    f("frame.time_epoch", "str", "Timestamp as epoch seconds with nanoseconds"),
    f("frame.len", "u64", "Original frame length on the wire"),
    f("frame.cap_len", "u64", "Captured frame length"),
    f("frame.protocols", "str", "Colon-separated protocol chain"),
    f("frame.interface_id", "u64", "Capture interface id"),
];

pub const ETH_FIELDS: &[FieldDef] = &[
    f("eth.dst", "str", "Destination MAC"),
    f("eth.src", "str", "Source MAC"),
    f("eth.addr", "str", "Source or destination MAC"),
    f("eth.type", "str", "EtherType (hex, e.g. 0x0800)"),
];

pub const VLAN_FIELDS: &[FieldDef] = &[
    f("vlan.id", "u64", "VLAN id"),
    f("vlan.priority", "u64", "VLAN priority"),
    f("vlan.dei", "u64", "Drop eligible indicator"),
    f("vlan.inner_type", "str", "Encapsulated EtherType"),
];

pub const ARP_FIELDS: &[FieldDef] = &[
    f("arp.opcode", "u64", "1 = request, 2 = reply"),
    f("arp.src.hw_mac", "str", "Sender hardware address"),
    f("arp.dst.hw_mac", "str", "Target hardware address"),
    f("arp.src.proto_ipv4", "str", "Sender protocol address"),
    f("arp.dst.proto_ipv4", "str", "Target protocol address"),
];

pub const IP_FIELDS: &[FieldDef] = &[
    f("ip.version", "u64", "IP version"),
    f("ip.hdr_len", "u64", "Header length in bytes"),
    f("ip.len", "u64", "Total length"),
    f("ip.id", "u64", "Identification"),
    f("ip.flags.df", "bool", "Don't fragment"),
    f("ip.flags.mf", "bool", "More fragments"),
    f("ip.frag_offset", "u64", "Fragment offset"),
    f("ip.ttl", "u64", "Time to live"),
    f("ip.proto", "u64", "Protocol number"),
    f("ip.checksum", "str", "Header checksum"),
    f("ip.checksum.status", "u64", "0 bad, 1 good, 2 unverified"),
    f("ip.src", "str", "Source address"),
    f("ip.dst", "str", "Destination address"),
    f("ip.addr", "str", "Source or destination address"),
];

pub const IPV6_FIELDS: &[FieldDef] = &[
    f("ipv6.version", "u64", "IP version"),
    f("ipv6.tclass", "u64", "Traffic class"),
    f("ipv6.flow", "u64", "Flow label"),
    f("ipv6.plen", "u64", "Payload length"),
    f("ipv6.nxt", "u64", "Next header"),
    f("ipv6.hlim", "u64", "Hop limit"),
    f("ipv6.src", "str", "Source address"),
    f("ipv6.dst", "str", "Destination address"),
    f("ipv6.addr", "str", "Source or destination address"),
];

pub const TCP_FIELDS: &[FieldDef] = &[
    f("tcp.srcport", "u64", "Source port"),
    f("tcp.dstport", "u64", "Destination port"),
    f("tcp.port", "u64", "Source or destination port"),
    f("tcp.seq", "u64", "Sequence number"),
    f("tcp.ack", "u64", "Acknowledgment number"),
    f("tcp.hdr_len", "u64", "Header length in bytes"),
    f("tcp.flags", "u64", "Raw flags field"),
    f("tcp.flags.syn", "bool", "SYN flag"),
    f("tcp.flags.ack", "bool", "ACK flag"),
    f("tcp.flags.fin", "bool", "FIN flag"),
    f("tcp.flags.rst", "bool", "RST flag"),
    f("tcp.flags.psh", "bool", "PSH flag"),
    f("tcp.flags.urg", "bool", "URG flag"),
    f("tcp.flags.ece", "bool", "ECE flag"),
    f("tcp.flags.cwr", "bool", "CWR flag"),
    f("tcp.window_size_value", "u64", "Window size"),
    f("tcp.checksum", "str", "Checksum"),
    f("tcp.checksum.status", "u64", "0 bad, 1 good, 2 unverified"),
    f("tcp.len", "u64", "TCP payload length"),
    f("tcp.stream", "u64", "Stream index"),
    f("tcp.payload", "bytes", "TCP payload"),
    f("tcp.analysis.retransmission", "bool", "Segment retransmission"),
];

pub const UDP_FIELDS: &[FieldDef] = &[
    f("udp.srcport", "u64", "Source port"),
    f("udp.dstport", "u64", "Destination port"),
    f("udp.port", "u64", "Source or destination port"),
    f("udp.length", "u64", "Length"),
    f("udp.checksum", "str", "Checksum"),
    f("udp.checksum.status", "u64", "0 bad, 1 good, 2 unverified"),
    f("udp.stream", "u64", "Stream index"),
];

pub const ICMP_FIELDS: &[FieldDef] = &[
    f("icmp.type", "u64", "Type"),
    f("icmp.code", "u64", "Code"),
    f("icmp.checksum", "str", "Checksum"),
    f("icmp.ident", "u64", "Identifier"),
    f("icmp.seq", "u64", "Sequence"),
];

pub const ICMPV6_FIELDS: &[FieldDef] = &[
    f("icmpv6.type", "u64", "Type"),
    f("icmpv6.code", "u64", "Code"),
    f("icmpv6.checksum", "str", "Checksum"),
];

pub const DNS_FIELDS: &[FieldDef] = &[
    f("dns.id", "u64", "Transaction id"),
    f("dns.flags.response", "bool", "True for responses"),
    f("dns.flags.opcode", "u64", "Opcode"),
    f("dns.flags.rcode", "u64", "Response code"),
    f("dns.count.queries", "u64", "Question count"),
    f("dns.count.answers", "u64", "Answer count"),
    f("dns.qry.name", "str", "Query name"),
    f("dns.qry.type", "u64", "Query type"),
    f("dns.qry.class", "u64", "Query class"),
    f("dns.a", "str", "A record address"),
    f("dns.aaaa", "str", "AAAA record address"),
    f("dns.cname", "str", "CNAME record target"),
    f("dns.ptr.domain_name", "str", "PTR record target"),
];

pub const DHCP_FIELDS: &[FieldDef] = &[
    f("dhcp.option.dhcp", "u64", "DHCP message type (1..8)"),
    f("dhcp.hw.mac_addr", "str", "Client hardware address"),
    f("dhcp.ip.client", "str", "Client IP address"),
    f("dhcp.ip.your", "str", "Your (assigned) IP address"),
    f("dhcp.ip.server", "str", "Server IP address"),
    f("dhcp.option.hostname", "str", "Host name option"),
    f("dhcp.option.requested_ip_address", "str", "Requested IP address"),
    f("dhcp.option.dhcp_server_id", "str", "Server identifier"),
    f("dhcp.option.lease_time", "u64", "Lease time"),
];

pub const NTP_FIELDS: &[FieldDef] = &[
    f("ntp.flags.mode", "u64", "Mode"),
    f("ntp.flags.version", "u64", "Version"),
    f("ntp.stratum", "u64", "Stratum"),
    f("ntp.ppoll", "u64", "Poll interval"),
    f("ntp.precision", "u64", "Precision"),
    f("ntp.rootdelay", "str", "Root delay"),
    f("ntp.rootdispersion", "str", "Root dispersion"),
    f("ntp.refid", "str", "Reference id"),
    f("ntp.reftime", "str", "Reference timestamp"),
    f("ntp.org", "str", "Origin timestamp"),
    f("ntp.rec", "str", "Receive timestamp"),
    f("ntp.xmt", "str", "Transmit timestamp"),
];

pub const TLS_FIELDS: &[FieldDef] = &[
    f("tls.record.content_type", "u64", "Record content type"),
    f("tls.record.version", "str", "Record version (e.g. 0x0303)"),
    f("tls.record.length", "u64", "Record length"),
    f("tls.handshake.type", "u64", "Handshake message type"),
    f("tls.handshake.version", "str", "Handshake version (e.g. 0x0303)"),
    f("tls.handshake.extensions_server_name", "str", "SNI server name"),
    f("tls.handshake.alpn.protocols", "str", "ALPN protocols, comma separated"),
    f("tls.handshake.supported_versions", "str", "Supported versions, comma separated"),
    f("tls.handshake.ja3", "str", "JA3 fingerprint (md5 hex)"),
    f("tls.app_data.len", "u64", "Encrypted application data length"),
];

pub const HTTP_FIELDS: &[FieldDef] = &[
    f("http.request.method", "str", "Request method"),
    f("http.request.uri", "str", "Request URI"),
    f("http.request.version", "str", "HTTP version"),
    f("http.host", "str", "Host header"),
    f("http.user_agent", "str", "User-Agent header"),
    f("http.content_length", "u64", "Content-Length header"),
    f("http.response.code", "u64", "Response status code"),
    f("http.response.phrase", "str", "Response reason phrase"),
    f("http.server", "str", "Server header"),
    f("http.content_type", "str", "Content-Type header"),
    f("http.authorization", "str", "Authorization header"),
];

pub const SSH_FIELDS: &[FieldDef] = &[
    f("ssh.protocol", "str", "Full SSH identification banner"),
    f("ssh.version", "str", "SSH protocol version (e.g. 2.0)"),
    f("ssh.software", "str", "Software identification"),
];

pub const DATA_FIELDS: &[FieldDef] = &[
    f("data.len", "u64", "Payload length"),
    f("data.data", "bytes", "Payload bytes"),
];

pub const PROTOCOLS: &[ProtocolDef] = &[
    ProtocolDef { abbrev: "frame", name: "Frame", fields: FRAME_FIELDS },
    ProtocolDef { abbrev: "eth", name: "Ethernet II", fields: ETH_FIELDS },
    ProtocolDef { abbrev: "vlan", name: "802.1Q Virtual LAN", fields: VLAN_FIELDS },
    ProtocolDef { abbrev: "arp", name: "Address Resolution Protocol", fields: ARP_FIELDS },
    ProtocolDef { abbrev: "ip", name: "Internet Protocol Version 4", fields: IP_FIELDS },
    ProtocolDef { abbrev: "ipv6", name: "Internet Protocol Version 6", fields: IPV6_FIELDS },
    ProtocolDef { abbrev: "tcp", name: "Transmission Control Protocol", fields: TCP_FIELDS },
    ProtocolDef { abbrev: "udp", name: "User Datagram Protocol", fields: UDP_FIELDS },
    ProtocolDef { abbrev: "icmp", name: "Internet Control Message Protocol", fields: ICMP_FIELDS },
    ProtocolDef { abbrev: "icmpv6", name: "ICMP for IPv6", fields: ICMPV6_FIELDS },
    ProtocolDef { abbrev: "dns", name: "Domain Name System", fields: DNS_FIELDS },
    ProtocolDef { abbrev: "dhcp", name: "Dynamic Host Configuration Protocol", fields: DHCP_FIELDS },
    ProtocolDef { abbrev: "ntp", name: "Network Time Protocol", fields: NTP_FIELDS },
    ProtocolDef { abbrev: "tls", name: "Transport Layer Security", fields: TLS_FIELDS },
    ProtocolDef { abbrev: "http", name: "Hypertext Transfer Protocol", fields: HTTP_FIELDS },
    ProtocolDef { abbrev: "ssh", name: "SSH Protocol", fields: SSH_FIELDS },
    ProtocolDef { abbrev: "data", name: "Data", fields: DATA_FIELDS },
];

pub fn protocol(abbrev: &str) -> Option<&'static ProtocolDef> {
    PROTOCOLS.iter().find(|p| p.abbrev == abbrev)
}

pub fn is_known_protocol(name: &str) -> bool {
    PROTOCOLS.iter().any(|p| p.abbrev == name)
}

pub fn is_known_field(name: &str) -> bool {
    PROTOCOLS
        .iter()
        .any(|p| p.fields.iter().any(|f| f.name == name))
}

pub fn field_def(name: &str) -> Option<&'static FieldDef> {
    PROTOCOLS
        .iter()
        .flat_map(|p| p.fields.iter())
        .find(|f| f.name == name)
}
