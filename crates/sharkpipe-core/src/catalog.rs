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
    f("frame.time_relative", "f64", "Seconds since the first frame"),
    f("frame.time_delta", "f64", "Seconds since the previous frame"),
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
    f("eth.src.vendor", "str", "Vendor name resolved from source MAC OUI"),
    f("eth.dst.vendor", "str", "Vendor name resolved from destination MAC OUI"),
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
    f("ip.src.resolved", "str", "Hostname resolved for source address"),
    f("ip.dst.resolved", "str", "Hostname resolved for destination address"),
    f("ip.src.scope", "str", "Address scope of source (private/loopback/link_local/multicast/broadcast/global/reserved)"),
    f("ip.dst.scope", "str", "Address scope of destination"),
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
    f("ipv6.frag.offset", "u64", "Fragment offset in bytes"),
    f("ipv6.frag.more", "bool", "More fragments"),
    f("ipv6.frag.id", "str", "Fragment identification (hex)"),
    f("ipv6.src.scope", "str", "Address scope of source"),
    f("ipv6.dst.scope", "str", "Address scope of destination"),
];

pub const IPV6_EXT_FIELDS: &[FieldDef] = &[
    f("ipv6.exthdr.type", "u64", "Extension header type (next header value)"),
    f("ipv6.exthdr.len", "u64", "Extension header length in bytes"),
    f("ipv6.exthdr.nxt", "u64", "Next header"),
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
    f("tcp.srcport.service", "str", "Service name for source port"),
    f("tcp.dstport.service", "str", "Service name for destination port"),
    f("tcp.analysis.retransmission", "bool", "Segment retransmission"),
    f("tcp.analysis.fast_retransmission", "bool", "Fast retransmission"),
    f("tcp.analysis.out_of_order", "bool", "Segment arrived out of order"),
    f("tcp.analysis.duplicate_ack", "bool", "Duplicate acknowledgment"),
    f("tcp.analysis.duplicate_ack_num", "u64", "Duplicate acknowledgment number"),
    f("tcp.analysis.zero_window", "bool", "Zero window advertised"),
    f("tcp.analysis.window_full", "bool", "Window full (sender filled receiver window)"),
    f("tcp.analysis.lost_segment", "bool", "Sequence gap before this segment"),
    f("tcp.analysis.keep_alive", "bool", "TCP keep-alive probe/ack"),
    f("tcp.analysis.ack_rtt", "f64", "Time between segment and its acknowledgment (seconds)"),
];

pub const UDP_FIELDS: &[FieldDef] = &[
    f("udp.srcport", "u64", "Source port"),
    f("udp.dstport", "u64", "Destination port"),
    f("udp.port", "u64", "Source or destination port"),
    f("udp.length", "u64", "Length"),
    f("udp.checksum", "str", "Checksum"),
    f("udp.checksum.status", "u64", "0 bad, 1 good, 2 unverified"),
    f("udp.stream", "u64", "Stream index"),
    f("udp.srcport.service", "str", "Service name for source port"),
    f("udp.dstport.service", "str", "Service name for destination port"),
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
    f("tls.handshake.random", "str", "Client/server random (hex)"),
    f("tls.handshake.extensions_server_name", "str", "SNI server name"),
    f("tls.handshake.alpn.protocols", "str", "ALPN protocols, comma separated"),
    f("tls.handshake.supported_versions", "str", "Supported versions, comma separated"),
    f("tls.handshake.ciphersuite", "str", "Cipher suite (hex, e.g. 0x1301)"),
    f("tls.handshake.ja3", "str", "JA3 fingerprint (md5 hex)"),
    f("tls.app_data.len", "u64", "Application data length"),
    f("tls.decrypted", "bool", "Record was decrypted with the keylog"),
    f("tls.handshake.cert_subject", "str", "Certificate subject (CN)"),
    f("tls.handshake.cert_san", "str", "Certificate subjectAltName DNS entries, comma separated"),
    f("tls.handshake.cert_issuer", "str", "Certificate issuer"),
    f("tls.handshake.cert_not_before", "str", "Certificate notBefore (ISO 8601)"),
    f("tls.handshake.cert_not_after", "str", "Certificate notAfter (ISO 8601)"),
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
    f("http.upgrade", "str", "Upgrade header (e.g. websocket)"),
];

pub const HTTP2_FIELDS: &[FieldDef] = &[
    f("http2.type", "u64", "Frame type"),
    f("http2.flags", "str", "Frame flags (hex)"),
    f("http2.streamid", "u64", "Stream id"),
    f("http2.length", "u64", "Frame payload length"),
    f("http2.headers.method", "str", ":method pseudo-header"),
    f("http2.headers.path", "str", ":path pseudo-header"),
    f("http2.headers.scheme", "str", ":scheme pseudo-header"),
    f("http2.headers.authority", "str", ":authority pseudo-header"),
    f("http2.headers.status", "str", ":status pseudo-header"),
    f("http2.header.name", "str", "Header name"),
    f("http2.header.value", "str", "Header value"),
    f("http2.data.len", "u64", "DATA payload length"),
    f("http2.settings.id", "u64", "Setting identifier"),
    f("http2.settings.value", "u64", "Setting value"),
];

pub const WEBSOCKET_FIELDS: &[FieldDef] = &[
    f("websocket.fin", "bool", "Final fragment of a message"),
    f("websocket.opcode", "u64", "Frame opcode (0 cont, 1 text, 2 binary, 8 close, 9 ping, 10 pong)"),
    f("websocket.mask", "bool", "Masked frame"),
    f("websocket.payload_len", "u64", "Payload length"),
    f("websocket.payload", "str", "Message payload (reassembled for fragmented messages)"),
];

pub const MQTT_FIELDS: &[FieldDef] = &[
    f("mqtt.type", "u64", "Packet type (1 CONNECT .. 14 DISCONNECT)"),
    f("mqtt.remaining_len", "u64", "Remaining length"),
    f("mqtt.protocol", "str", "Protocol name (MQTT)"),
    f("mqtt.protocol_version", "u64", "Protocol version (4 = 3.1.1)"),
    f("mqtt.flags.clean_session", "bool", "Clean session"),
    f("mqtt.keep_alive", "u64", "Keep alive seconds"),
    f("mqtt.clientid", "str", "Client identifier"),
    f("mqtt.connack.rc", "u64", "CONNACK return code"),
    f("mqtt.publish.dup", "bool", "PUBLISH duplicate flag"),
    f("mqtt.publish.qos", "u64", "PUBLISH QoS"),
    f("mqtt.publish.retain", "bool", "PUBLISH retain flag"),
    f("mqtt.topic", "str", "PUBLISH topic"),
    f("mqtt.msgid", "u64", "Message id"),
    f("mqtt.payload", "str", "PUBLISH payload"),
    f("mqtt.payload.len", "u64", "PUBLISH payload length"),
    f("mqtt.subscribe.topic", "str", "SUBSCRIBE topic filter"),
    f("mqtt.subscribe.qos", "u64", "SUBSCRIBE requested QoS"),
    f("mqtt.suback.rc", "u64", "SUBACK return code"),
];

pub const SMTP_FIELDS: &[FieldDef] = &[
    f("smtp.request.command", "str", "Command verb"),
    f("smtp.req.arg", "str", "Command argument"),
    f("smtp.response.code", "u64", "Response code"),
    f("smtp.response.parameter", "str", "Response text"),
    f("smtp.from", "str", "MAIL FROM / From header address"),
    f("smtp.to", "str", "RCPT TO / To header address"),
    f("smtp.subject", "str", "Subject header"),
    f("smtp.data.len", "u64", "DATA content length"),
];

pub const TSHARK_FIELDS: &[FieldDef] = &[
    f("tshark.protocol", "str", "Wireshark Protocol column"),
    f("tshark.info", "str", "Wireshark Info column"),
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

pub const QUIC_FIELDS: &[FieldDef] = &[
    f("quic.header.form", "u64", "Packet form: 0 short, 1 long"),
    f("quic.version", "str", "QUIC version (hex, e.g. 0x00000001)"),
    f("quic.long.packet_type", "u64", "Long header type: 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry"),
    f("quic.dcid", "str", "Destination connection ID (hex)"),
    f("quic.scid", "str", "Source connection ID (hex)"),
    f("quic.token_length", "u64", "Token length (Initial)"),
    f("quic.packet_number", "u64", "Decoded packet number"),
    f("quic.connection.number", "u64", "QUIC connection index"),
    f("quic.frame.type", "u64", "QUIC frame type"),
    f("quic.decrypted", "bool", "Packet was decrypted"),
    f("quic.key_phase", "bool", "1-RTT key phase bit"),
];

pub const HTTP3_FIELDS: &[FieldDef] = &[
    f("http3.frame_type", "u64", "HTTP/3 frame type"),
    f("http3.frame_length", "u64", "HTTP/3 frame length"),
];

pub const SMB2_FIELDS: &[FieldDef] = &[
    f("smb2.cmd", "u64", "SMB2 command"),
    f("smb2.status", "str", "SMB2 status (hex)"),
    f("smb2.flags.response", "bool", "True for response messages"),
    f("smb2.message_id", "u64", "SMB2 message id"),
    f("smb2.tid", "u64", "Tree id"),
    f("smb2.session_id", "u64", "Session id"),
    f("smb2.filename", "str", "SMB2 filename"),
    f("smb2.dialect", "str", "SMB2 dialect"),
];

pub const PGSQL_FIELDS: &[FieldDef] = &[
    f("pgsql.type", "str", "Message type character"),
    f("pgsql.length", "u64", "Message length"),
    f("pgsql.query", "str", "Simple query text"),
    f("pgsql.user", "str", "Startup user"),
    f("pgsql.database", "str", "Startup database"),
];

pub const MYSQL_FIELDS: &[FieldDef] = &[
    f("mysql.packet_length", "u64", "Packet length"),
    f("mysql.packet_number", "u64", "Packet sequence number"),
    f("mysql.command", "u64", "Command code"),
    f("mysql.query", "str", "SQL query text"),
    f("mysql.user", "str", "Login user"),
    f("mysql.db", "str", "Login database"),
];

pub const REDIS_FIELDS: &[FieldDef] = &[
    f("redis.command", "str", "RESP command"),
    f("redis.args", "str", "Command arguments, space separated"),
    f("redis.db", "u64", "Selected database number"),
    f("redis.error", "str", "RESP error message"),
];

pub const WIREGUARD_FIELDS: &[FieldDef] = &[
    f("wireguard.type", "u64", "Message type: 1 Handshake Initiation, 2 Response, 3 Cookie, 4 Transport Data"),
    f("wireguard.sender_index", "u64", "Sender index"),
    f("wireguard.receiver_index", "u64", "Receiver index"),
    f("wireguard.counter", "u64", "Transport packet counter"),
];

pub const DTLS_FIELDS: &[FieldDef] = &[
    f("dtls.record.content_type", "u64", "DTLS record content type"),
    f("dtls.record.version", "str", "DTLS record version"),
    f("dtls.handshake.type", "u64", "DTLS handshake type"),
    f("dtls.handshake.extensions_server_name", "str", "SNI server name"),
    f("dtls.handshake.extensions_alpn_str", "str", "ALPN protocols"),
    f("dtls.handshake.ja3", "str", "JA3 fingerprint (md5 hex)"),
];

pub const RADIUS_FIELDS: &[FieldDef] = &[
    f("radius.code", "u64", "RADIUS packet code"),
    f("radius.id", "u64", "RADIUS identifier"),
    f("radius.length", "u64", "RADIUS length"),
    f("radius.authenticator", "str", "RADIUS authenticator (hex)"),
    f("radius.user_name", "str", "User-Name attribute"),
    f("radius.called_station_id", "str", "Called-Station-Id attribute"),
    f("radius.calling_station_id", "str", "Calling-Station-Id attribute"),
    f("radius.nas_ip_address", "str", "NAS-IP-Address attribute"),
    f("radius.avp.type", "u64", "Attribute type"),
    f("radius.avp.value", "str", "Attribute value"),
];

pub const SNMP_FIELDS: &[FieldDef] = &[
    f("snmp.version", "u64", "SNMP version"),
    f("snmp.community", "str", "Community string"),
    f("snmp.pdu_type", "u64", "PDU type"),
    f("snmp.request_id", "u64", "Request id"),
    f("snmp.name", "str", "Variable binding OID"),
    f("snmp.value", "str", "Variable binding value"),
    f("snmp.error_status", "u64", "Error status"),
    f("snmp.error_index", "u64", "Error index"),
    f("snmp.msg_id", "u64", "SNMPv3 message id"),
    f("snmp.msg_max_size", "u64", "SNMPv3 message max size"),
    f("snmp.msg_flags", "u64", "SNMPv3 message flags"),
    f("snmp.msg_security_model", "u64", "SNMPv3 security model"),
    f("snmp.msg_user_name", "str", "SNMPv3 user name"),
    f("snmp.msg_auth_params", "str", "SNMPv3 authentication parameters (hex)"),
    f("snmp.msg_priv_params", "str", "SNMPv3 privacy parameters (hex)"),
];

pub const FTP_FIELDS: &[FieldDef] = &[
    f("ftp.request.command", "str", "FTP request command"),
    f("ftp.request.arg", "str", "FTP request argument"),
    f("ftp.response.code", "u64", "FTP response code"),
    f("ftp.response.arg", "str", "FTP response argument"),
];

pub const SIP_FIELDS: &[FieldDef] = &[
    f("sip.method", "str", "SIP request method"),
    f("sip.request_uri", "str", "SIP request URI"),
    f("sip.response_code", "u64", "SIP response status code"),
    f("sip.from", "str", "SIP From header"),
    f("sip.to", "str", "SIP To header"),
    f("sip.call_id", "str", "SIP Call-ID header"),
    f("sip.cseq", "str", "SIP CSeq header"),
];

pub const RTP_FIELDS: &[FieldDef] = &[
    f("rtp.version", "u64", "RTP version"),
    f("rtp.p_type", "u64", "RTP payload type"),
    f("rtp.seq", "u64", "RTP sequence number"),
    f("rtp.timestamp", "u64", "RTP timestamp"),
    f("rtp.ssrc", "u64", "RTP synchronization source"),
    f("rtp.marker", "bool", "RTP marker bit"),
];

pub const DHCPV6_FIELDS: &[FieldDef] = &[
    f("dhcpv6.msgtype", "u64", "DHCPv6 message type"),
    f("dhcpv6.transaction_id", "str", "DHCPv6 transaction id (hex)"),
    f("dhcpv6.client_id", "str", "DHCPv6 client identifier (hex)"),
    f("dhcpv6.server_id", "str", "DHCPv6 server identifier (hex)"),
    f("dhcpv6.option.code", "u64", "DHCPv6 option code"),
];

pub const LDAP_FIELDS: &[FieldDef] = &[
    f("ldap.message_id", "u64", "LDAP message ID"),
    f("ldap.protocol_op", "str", "LDAP protocol operation"),
    f("ldap.result_code", "u64", "LDAP result code"),
    f("ldap.name", "str", "LDAP bind name"),
    f("ldap.base_object", "str", "LDAP search base object"),
    f("ldap.version", "u64", "LDAP version"),
];

pub const KERBEROS_FIELDS: &[FieldDef] = &[
    f("kerberos.msg_type", "u64", "Kerberos message type"),
    f("kerberos.realm", "str", "Kerberos realm"),
    f("kerberos.cname", "str", "Kerberos client name"),
    f("kerberos.sname", "str", "Kerberos server name"),
    f("kerberos.error_code", "u64", "Kerberos error code"),
];

pub const COAP_FIELDS: &[FieldDef] = &[
    f("coap.version", "u64", "CoAP version"),
    f("coap.type", "u64", "CoAP message type"),
    f("coap.code", "u64", "CoAP code"),
    f("coap.message_id", "u64", "CoAP message id"),
    f("coap.option.number", "u64", "CoAP option number"),
    f("coap.option.value", "str", "CoAP option value"),
    f("coap.payload", "str", "CoAP payload"),
];

pub const GRPC_FIELDS: &[FieldDef] = &[
    f("grpc.compressed_flag", "u64", "Compressed flag"),
    f("grpc.encoding", "str", "gRPC message-encoding (gzip / identity)"),
    f("grpc.message_length", "u64", "Message length"),
    f("grpc.message", "str", "Decoded protobuf summary"),
    f("grpc.proto_field_number", "u64", "Protobuf field number"),
    f("grpc.proto_wire_type", "u64", "Protobuf wire type"),
    f("grpc.proto_value", "str", "Protobuf field value"),
];

pub const PROTOCOLS: &[ProtocolDef] = &[
    ProtocolDef { abbrev: "frame", name: "Frame", fields: FRAME_FIELDS },
    ProtocolDef { abbrev: "eth", name: "Ethernet II", fields: ETH_FIELDS },
    ProtocolDef { abbrev: "vlan", name: "802.1Q Virtual LAN", fields: VLAN_FIELDS },
    ProtocolDef { abbrev: "arp", name: "Address Resolution Protocol", fields: ARP_FIELDS },
    ProtocolDef { abbrev: "ip", name: "Internet Protocol Version 4", fields: IP_FIELDS },
    ProtocolDef { abbrev: "ipv6", name: "Internet Protocol Version 6", fields: IPV6_FIELDS },
    ProtocolDef { abbrev: "ipv6.ext", name: "IPv6 Extension Header", fields: IPV6_EXT_FIELDS },
    ProtocolDef { abbrev: "tcp", name: "Transmission Control Protocol", fields: TCP_FIELDS },
    ProtocolDef { abbrev: "udp", name: "User Datagram Protocol", fields: UDP_FIELDS },
    ProtocolDef { abbrev: "icmp", name: "Internet Control Message Protocol", fields: ICMP_FIELDS },
    ProtocolDef { abbrev: "icmpv6", name: "ICMP for IPv6", fields: ICMPV6_FIELDS },
    ProtocolDef { abbrev: "dns", name: "Domain Name System", fields: DNS_FIELDS },
    ProtocolDef { abbrev: "dhcp", name: "Dynamic Host Configuration Protocol", fields: DHCP_FIELDS },
    ProtocolDef { abbrev: "ntp", name: "Network Time Protocol", fields: NTP_FIELDS },
    ProtocolDef { abbrev: "tls", name: "Transport Layer Security", fields: TLS_FIELDS },
    ProtocolDef { abbrev: "http", name: "Hypertext Transfer Protocol", fields: HTTP_FIELDS },
    ProtocolDef { abbrev: "http2", name: "Hypertext Transfer Protocol Version 2", fields: HTTP2_FIELDS },
    ProtocolDef { abbrev: "websocket", name: "WebSocket", fields: WEBSOCKET_FIELDS },
    ProtocolDef { abbrev: "mqtt", name: "MQ Telemetry Transport", fields: MQTT_FIELDS },
    ProtocolDef { abbrev: "smtp", name: "Simple Mail Transfer Protocol", fields: SMTP_FIELDS },
    ProtocolDef { abbrev: "ssh", name: "SSH Protocol", fields: SSH_FIELDS },
    ProtocolDef { abbrev: "quic", name: "QUIC IETF", fields: QUIC_FIELDS },
    ProtocolDef { abbrev: "http3", name: "Hypertext Transfer Protocol Version 3", fields: HTTP3_FIELDS },
    ProtocolDef { abbrev: "smb2", name: "SMB2", fields: SMB2_FIELDS },
    ProtocolDef { abbrev: "pgsql", name: "PostgreSQL", fields: PGSQL_FIELDS },
    ProtocolDef { abbrev: "mysql", name: "MySQL Protocol", fields: MYSQL_FIELDS },
    ProtocolDef { abbrev: "redis", name: "Redis RESP", fields: REDIS_FIELDS },
    ProtocolDef { abbrev: "wireguard", name: "WireGuard", fields: WIREGUARD_FIELDS },
    ProtocolDef { abbrev: "dtls", name: "Datagram Transport Layer Security", fields: DTLS_FIELDS },
    ProtocolDef { abbrev: "radius", name: "RADIUS", fields: RADIUS_FIELDS },
    ProtocolDef { abbrev: "snmp", name: "Simple Network Management Protocol", fields: SNMP_FIELDS },
    ProtocolDef { abbrev: "grpc", name: "gRPC", fields: GRPC_FIELDS },
    ProtocolDef { abbrev: "ftp", name: "File Transfer Protocol", fields: FTP_FIELDS },
    ProtocolDef { abbrev: "sip", name: "Session Initiation Protocol", fields: SIP_FIELDS },
    ProtocolDef { abbrev: "rtp", name: "Real-Time Transport Protocol", fields: RTP_FIELDS },
    ProtocolDef { abbrev: "dhcpv6", name: "DHCPv6", fields: DHCPV6_FIELDS },
    ProtocolDef { abbrev: "ldap", name: "Lightweight Directory Access Protocol", fields: LDAP_FIELDS },
    ProtocolDef { abbrev: "kerberos", name: "Kerberos", fields: KERBEROS_FIELDS },
    ProtocolDef { abbrev: "coap", name: "Constrained Application Protocol", fields: COAP_FIELDS },
    ProtocolDef { abbrev: "tshark", name: "tshark fallback", fields: TSHARK_FIELDS },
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
