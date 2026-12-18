use sharkpipe_core::filter::CompiledFilter;
use sharkpipe_core::{
    ExpertInfo, Field, FieldValue, FilterError, FrameMeta, Layer, Packet,
};

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

fn meta(number: u32) -> FrameMeta {
    FrameMeta {
        number,
        ts_sec: 1_700_000_000,
        ts_nsec: 0,
        captured_len: 100,
        original_len: 100,
        link_type: 1,
        interface_id: 0,
    }
}

fn field(name: &str, value: FieldValue, display: &str) -> Field {
    Field {
        name: name.to_string(),
        label: name.to_string(),
        value,
        display: display.to_string(),
        protocol: name.split('.').next().unwrap_or("").to_string(),
    }
}

fn u64f(name: &str, v: u64) -> Field {
    field(name, FieldValue::U64(v), &v.to_string())
}

fn i64f(name: &str, v: i64) -> Field {
    field(name, FieldValue::I64(v), &v.to_string())
}

fn floatf(name: &str, v: f64) -> Field {
    field(name, FieldValue::Float(v), &v.to_string())
}

fn strf(name: &str, s: &str) -> Field {
    field(name, FieldValue::Str(s.to_string()), s)
}

fn boolf(name: &str, b: bool) -> Field {
    field(name, FieldValue::Bool(b), if b { "1" } else { "0" })
}

fn bytesf(name: &str, b: &[u8]) -> Field {
    let hex: String = b.iter().map(|x| format!("{:02x}", x)).collect();
    field(name, FieldValue::Bytes(b.to_vec()), &format!("0x{}", hex))
}

fn layer(protocol: &str, fields: Vec<Field>) -> Layer {
    Layer {
        protocol: protocol.to_string(),
        name: protocol.to_string(),
        start: 0,
        end: 0,
        reassembled: false,
        fields,
        expert: Vec::<ExpertInfo>::new(),
    }
}

fn packet_with(layers: Vec<Layer>) -> Packet {
    Packet {
        meta: meta(1),
        layers,
        info: String::new(),
        expert: Vec::new(),
        consumed: 0,
        top_protocol: "data".to_string(),
    }
}

fn sample_packet() -> Packet {
    packet_with(vec![
        layer(
            "frame",
            vec![
                u64f("frame.number", 1),
                u64f("frame.len", 100),
                u64f("frame.cap_len", 100),
                strf("frame.protocols", "eth:ip:tcp"),
            ],
        ),
        layer(
            "eth",
            vec![
                strf("eth.src", "aa:bb:cc:dd:ee:ff"),
                strf("eth.dst", "11:22:33:44:55:66"),
                strf("eth.type", "0x0800"),
            ],
        ),
        layer(
            "ip",
            vec![
                strf("ip.src", "192.168.1.10"),
                strf("ip.dst", "10.0.0.5"),
                u64f("ip.ttl", 64),
                u64f("ip.proto", 6),
                u64f("ip.len", 100),
            ],
        ),
        layer(
            "tcp",
            vec![
                u64f("tcp.srcport", 12345),
                u64f("tcp.dstport", 443),
                boolf("tcp.flags.syn", true),
                boolf("tcp.flags.ack", false),
                bytesf("tcp.payload", b"GET / HTTP/1.1\r\n"),
            ],
        ),
    ])
}

fn multi_port_packet() -> Packet {
    packet_with(vec![
        layer("frame", vec![u64f("frame.number", 2)]),
        layer(
            "tcp",
            vec![
                u64f("tcp.dstport", 12345),
                u64f("tcp.dstport", 443),
            ],
        ),
    ])
}

fn dns_packet() -> Packet {
    packet_with(vec![
        layer("frame", vec![u64f("frame.number", 3)]),
        layer(
            "dns",
            vec![
                strf("dns.qry.name", "example.com"),
                strf("dns.a", "93.184.216.34"),
                strf("dns.a", "2606:2800:220:1:248:1893:25c8:1946"),
            ],
        ),
    ])
}

fn m(pkt: &Packet, expr: &str) -> bool {
    CompiledFilter::compile(expr)
        .unwrap_or_else(|e| panic!("compile failed for `{expr}`: {e}"))
        .matches(pkt)
}

// ---------------------------------------------------------------------------
// Equality
// ---------------------------------------------------------------------------

#[test]
fn eq_u64_field() {
    let pkt = sample_packet();
    assert!(m(&pkt, "frame.number == 1"));
    assert!(!m(&pkt, "frame.number == 2"));
    assert!(m(&pkt, "ip.ttl == 64"));
    assert!(m(&pkt, "ip.ttl == 0x40"));
    assert!(m(&pkt, "ip.ttl == 64.0"));
}

#[test]
fn eq_str_field() {
    let pkt = packet_with(vec![layer(
        "http",
        vec![strf("http.host", "Example.COM"), strf("http.request.uri", "/index.html")],
    )]);
    assert!(m(&pkt, "http.host == \"Example.COM\""));
    assert!(!m(&pkt, "http.host == \"example.com\"")); // case-sensitive
    assert!(m(&pkt, "http.host == 'Example.COM'")); // single quotes
    assert!(m(&pkt, "http.request.uri contains \"index\""));
}

#[test]
fn eq_bool_field() {
    let pkt = sample_packet();
    assert!(m(&pkt, "tcp.flags.syn == true"));
    assert!(!m(&pkt, "tcp.flags.syn == false"));
    assert!(m(&pkt, "tcp.flags.ack == false"));
    assert!(!m(&pkt, "tcp.flags.ack == true"));
    // numeric 1/0 accepted for bool fields
    assert!(m(&pkt, "tcp.flags.syn == 1"));
    assert!(m(&pkt, "tcp.flags.ack == 0"));
    assert!(!m(&pkt, "tcp.flags.syn == 0"));
}

#[test]
fn eq_hex_and_signed_and_float() {
    let pkt = packet_with(vec![layer(
        "ntp",
        vec![
            i64f("ntp.precision", -3),
            floatf("ntp.rootdelay", 1.5),
            u64f("ntp.stratum", 0x10),
        ],
    )]);
    assert!(m(&pkt, "ntp.stratum == 16"));
    assert!(m(&pkt, "ntp.stratum == 0x10"));
    assert!(m(&pkt, "ntp.precision != 3"));
    assert!(m(&pkt, "ntp.rootdelay == 1.5"));
    assert!(m(&pkt, "ntp.rootdelay > 1.0"));
}

// ---------------------------------------------------------------------------
// Multi-valued fields
// ---------------------------------------------------------------------------

#[test]
fn multi_value_eq() {
    let pkt = multi_port_packet();
    assert!(m(&pkt, "tcp.dstport == 443"));
    assert!(m(&pkt, "tcp.dstport == 12345"));
    assert!(!m(&pkt, "tcp.dstport == 80"));
}

#[test]
fn multi_value_ip_eq() {
    let pkt = dns_packet();
    assert!(m(&pkt, "dns.a == 93.184.216.34"));
    assert!(m(&pkt, "dns.a == 2606:2800:220:1:248:1893:25c8:1946"));
    assert!(!m(&pkt, "dns.a == 1.1.1.1"));
}

#[test]
fn multi_value_ne_semantics() {
    let pkt = multi_port_packet();
    // "tcp.dstport != 443": 443 is present among the values -> false
    assert!(!m(&pkt, "tcp.dstport != 443"));
    // no value equals 80 -> true
    assert!(m(&pkt, "tcp.dstport != 80"));
    // value set with != : none of the values equals any literal
    assert!(!m(&pkt, "tcp.dstport != {443, 80}"));
    assert!(m(&pkt, "tcp.dstport != {80, 81}"));
}

#[test]
fn nonexistent_field_is_false_including_ne() {
    let pkt = sample_packet();
    assert!(!m(&pkt, "http.host == \"example.com\""));
    assert!(!m(&pkt, "http.host != \"example.com\""));
    assert!(!m(&pkt, "http.host != {\"a\", \"b\"}"));
    assert!(!m(&pkt, "http.host contains \"x\""));
    assert!(!m(&pkt, "http.host > 1"));
    assert!(!m(&pkt, "http.host"));
}

// ---------------------------------------------------------------------------
// Ordering
// ---------------------------------------------------------------------------

#[test]
fn numeric_ordering() {
    let pkt = sample_packet();
    assert!(m(&pkt, "ip.ttl > 60"));
    assert!(m(&pkt, "ip.ttl >= 64"));
    assert!(!m(&pkt, "ip.ttl > 64"));
    assert!(m(&pkt, "ip.ttl < 65"));
    assert!(m(&pkt, "ip.ttl <= 64"));
    assert!(!m(&pkt, "ip.ttl < 64"));
    assert!(!m(&pkt, "ip.ttl >= 65"));
}

#[test]
fn ordering_on_multi_valued_fields() {
    let pkt = multi_port_packet();
    assert!(m(&pkt, "tcp.dstport > 1000")); // 12345 satisfies
    assert!(!m(&pkt, "tcp.dstport > 40000")); // neither satisfies
    assert!(m(&pkt, "tcp.dstport < 500")); // 443 satisfies
    assert!(m(&pkt, "tcp.dstport >= 443"));
    assert!(m(&pkt, "tcp.dstport <= 443"));
}

#[test]
fn ordering_on_string_is_false() {
    let pkt = sample_packet();
    assert!(!m(&pkt, "ip.src > 10"));
}

// ---------------------------------------------------------------------------
// contains
// ---------------------------------------------------------------------------

#[test]
fn contains_on_str() {
    let pkt = packet_with(vec![layer(
        "http",
        vec![
            strf("http.user_agent", "Mozilla/5.0 (X11; Linux x86_64)"),
            strf("http.host", "api.example.com"),
        ],
    )]);
    assert!(m(&pkt, "http.user_agent contains \"Mozilla\""));
    assert!(m(&pkt, "http.user_agent contains \"Linux\""));
    assert!(!m(&pkt, "http.user_agent contains \"Windows\""));
    assert!(m(&pkt, "http.host contains \".example.\""));
    // numeric literal with contains -> false
    assert!(!m(&pkt, "http.user_agent contains 123"));
}

#[test]
fn contains_on_bytes() {
    let pkt = sample_packet();
    assert!(m(&pkt, "tcp.payload contains \"GET / HTTP\""));
    assert!(m(&pkt, "tcp.payload contains \"HTTP/1.1\""));
    assert!(!m(&pkt, "tcp.payload contains \"POST\""));
    // bytes field with numeric literal -> false
    assert!(!m(&pkt, "tcp.payload contains 123"));

    let pkt2 = packet_with(vec![layer(
        "data",
        vec![bytesf("data.data", b"\x00\x01HTTP\x00\x02")],
    )]);
    assert!(m(&pkt2, "data.data contains \"HTTP\""));
    assert!(!m(&pkt2, "data.data contains \"HTTPS\""));
}

#[test]
fn bytes_equality_with_str_literal() {
    let pkt = packet_with(vec![layer("data", vec![bytesf("data.data", b"ABC")])]);
    assert!(m(&pkt, "data.data == \"ABC\""));
    assert!(!m(&pkt, "data.data == \"ABD\""));
}

// ---------------------------------------------------------------------------
// matches / ~
// ---------------------------------------------------------------------------

#[test]
fn matches_regex_on_str() {
    let pkt = packet_with(vec![layer(
        "http",
        vec![
            strf("http.host", "example.com"),
            strf("http.user_agent", "curl/8.4.0"),
        ],
    )]);
    assert!(m(&pkt, "http.host matches \"^ex.*\\.com$\""));
    assert!(m(&pkt, "http.host matches \"example\""));
    assert!(!m(&pkt, "http.host matches \"^other\""));
    assert!(m(&pkt, "http.host ~ \"^ex\"")); // ~ alias
    assert!(m(&pkt, "http.user_agent matches \"^curl/[0-9.]+$\""));
    assert!(m(&pkt, "http.user_agent ~ '[Cc]url'"));
}

#[test]
fn matches_on_numeric_uses_display() {
    let pkt = sample_packet();
    assert!(m(&pkt, "frame.number matches \"^1$\""));
    assert!(m(&pkt, "ip.ttl ~ \"6[0-9]\""));
    assert!(!m(&pkt, "ip.ttl matches \"^5$\""));
}

#[test]
fn invalid_regex_is_parse_error() {
    let err = CompiledFilter::compile("ip.src matches \"[\"").unwrap_err();
    match err {
        FilterError::Parse { message, position } => {
            assert!(message.contains("invalid regex"), "message: {message}");
            assert_eq!(position, "ip.src matches ".len());
        }
        other => panic!("expected Parse error, got {other:?}"),
    }
    assert!(CompiledFilter::compile("ip.src ~ \"(unclosed\"").is_err());
}

#[test]
fn matches_requires_string_literal() {
    let err = CompiledFilter::compile("ip.src matches 123").unwrap_err();
    assert!(matches!(err, FilterError::Parse { .. }));
}

// ---------------------------------------------------------------------------
// Value sets / in
// ---------------------------------------------------------------------------

#[test]
fn in_value_set() {
    let pkt = sample_packet();
    assert!(m(&pkt, "tcp.dstport in {80, 443, 8080}"));
    assert!(m(&pkt, "tcp.dstport in {80 443}"));
    assert!(!m(&pkt, "tcp.dstport in {80, 81}"));
    assert!(m(&pkt, "ip.ttl in {53, 64}"));
}

#[test]
fn in_value_set_multi_valued() {
    let pkt = multi_port_packet();
    assert!(m(&pkt, "tcp.dstport in {80, 12345}"));
    assert!(m(&pkt, "tcp.dstport in {443, 9999}"));
    assert!(!m(&pkt, "tcp.dstport in {80, 81}"));
}

#[test]
fn eq_value_set_is_any_equal() {
    let pkt = multi_port_packet();
    assert!(m(&pkt, "tcp.dstport == {80, 443}"));
    assert!(m(&pkt, "tcp.dstport == {12345, 443}"));
    assert!(!m(&pkt, "tcp.dstport == {80, 81}"));
    // strings and IPs in sets
    let dns = dns_packet();
    assert!(m(&dns, "dns.a == {1.1.1.1, 93.184.216.34}"));
    assert!(m(&dns, "dns.qry.name in {\"a.com\", \"example.com\"}"));
}

#[test]
fn in_requires_value_set() {
    let err = CompiledFilter::compile("tcp.dstport in 443").unwrap_err();
    match err {
        FilterError::Parse { message, .. } => assert!(message.contains("value set"), "{message}"),
        other => panic!("expected Parse, got {other:?}"),
    }
}

#[test]
fn bad_value_sets() {
    assert!(CompiledFilter::compile("tcp.dstport in {}").is_err());
    assert!(CompiledFilter::compile("tcp.dstport in {80").is_err());
    assert!(CompiledFilter::compile("tcp.dstport > {80}").is_err());
    assert!(CompiledFilter::compile("tcp.dstport contains {80}").is_err());
}

// ---------------------------------------------------------------------------
// IP / MAC normalization
// ---------------------------------------------------------------------------

#[test]
fn ipv6_normalization() {
    let pkt = packet_with(vec![layer(
        "ipv6",
        vec![strf("ipv6.src", "fe80:0:0:0:0:0:0:1"), strf("ipv6.dst", "2001:db8::1")],
    )]);
    assert!(m(&pkt, "ipv6.src == fe80::1"));
    assert!(m(&pkt, "ipv6.dst == 2001:0db8:0:0:0:0:0:1"));
    assert!(!m(&pkt, "ipv6.src == fe80::2"));
    // normalized equality also works with quoted string literals
    assert!(m(&pkt, "ipv6.src == \"fe80::1\""));
}

#[test]
fn ipv4_equality() {
    let pkt = sample_packet();
    assert!(m(&pkt, "ip.src == 192.168.1.10"));
    assert!(m(&pkt, "ip.dst == 10.0.0.5"));
    assert!(!m(&pkt, "ip.src == 192.168.1.11"));
    // quoted literal also compares via IP normalization
    assert!(m(&pkt, "ip.src == \"192.168.1.10\""));
    // in set
    assert!(m(&pkt, "ip.src in {10.0.0.1, 192.168.1.10}"));
}

#[test]
fn ip_fallback_when_field_not_parsable() {
    // e.g. dhcp.option.dhcp_server_id holding "0.0.0.0" or empty string
    let pkt = packet_with(vec![layer(
        "dhcp",
        vec![
            strf("dhcp.option.dhcp_server_id", "192.168.1.1"),
            strf("dhcp.ip.client", "0.0.0.0"),
            strf("dhcp.option.hostname", ""),
        ],
    )]);
    assert!(m(&pkt, "dhcp.option.dhcp_server_id == 192.168.1.1"));
    assert!(m(&pkt, "dhcp.ip.client == 0.0.0.0"));
    assert!(m(&pkt, "dhcp.option.hostname != 192.168.1.1"));
}

#[test]
fn mac_case_insensitive() {
    let pkt = sample_packet();
    // MAC literal (unquoted) normalized to lowercase
    assert!(m(&pkt, "eth.src == aa:bb:cc:dd:ee:ff"));
    assert!(m(&pkt, "eth.src == AA:BB:CC:DD:EE:FF"));
    assert!(!m(&pkt, "eth.src == aa:bb:cc:dd:ee:00"));
    // quoted MAC string compared case-insensitively too
    assert!(m(&pkt, "eth.src == \"AA:BB:CC:DD:EE:FF\""));
    assert!(!m(&pkt, "eth.dst != 11:22:33:44:55:66"));
    assert!(m(&pkt, "eth.dst != 00:00:00:00:00:00"));
}

// ---------------------------------------------------------------------------
// Protocol presence / bare fields / boolean logic
// ---------------------------------------------------------------------------

#[test]
fn protocol_presence() {
    let pkt = sample_packet();
    assert!(m(&pkt, "tcp"));
    assert!(m(&pkt, "ip"));
    assert!(m(&pkt, "eth"));
    assert!(!m(&pkt, "tls"));
    assert!(!m(&pkt, "dns"));
    assert!(m(&pkt, "!tls"));
    assert!(m(&pkt, "not tls"));
    assert!(!m(&pkt, "!tcp"));
    // frame is always present, even without a frame layer
    let pkt2 = packet_with(vec![layer("tcp", vec![u64f("tcp.srcport", 1)])]);
    assert!(m(&pkt2, "frame"));
    assert!(m(&pkt2, "tcp"));
    assert!(m(&pkt, "TCP")); // protocol lookup is case-insensitive
}

#[test]
fn bare_field_existence() {
    let pkt = sample_packet();
    assert!(m(&pkt, "frame.number"));
    assert!(m(&pkt, "ip.src"));
    assert!(m(&pkt, "tcp.flags.syn"));
    assert!(!m(&pkt, "http.host"));
    assert!(!m(&pkt, "dns.a"));
    assert!(m(&pkt, "!http.host"));
}

#[test]
fn and_or_precedence() {
    let pkt = sample_packet(); // has ip + tcp, no tls/dns
    assert!(m(&pkt, "tcp && ip"));
    assert!(!m(&pkt, "tcp && tls"));
    assert!(m(&pkt, "tcp || tls"));
    assert!(m(&pkt, "tcp and ip"));
    assert!(!m(&pkt, "tcp and tls"));
    // ip || dns && tls  ==  ip || (dns && tls)  ==  true
    assert!(m(&pkt, "ip || dns && tls"));
    // (ip || dns) && tls would be false, so precedence is proven
    assert!(!m(&pkt, "(ip || dns) && tls"));
    // tcp && (ip || tls) == true
    assert!(m(&pkt, "tcp && (ip || tls)"));
}

#[test]
fn not_precedence() {
    // packet with tls only (no ip)
    let pkt = packet_with(vec![layer("tls", vec![u64f("tls.record.length", 5)])]);
    // !tls && ip  ==  (!tls) && ip  ==  false && false == false
    // (if parsed as !(tls && ip) it would be true)
    assert!(!m(&pkt, "!tls && ip"));
    assert!(m(&pkt, "!(tls && ip)"));
    // (!tls) || ip == false || false == false; if parsed as !(tls || ip) it would be true
    assert!(!m(&pkt, "!tls || ip"));
    assert!(!m(&pkt, "!(tls || ip)"));
}

#[test]
fn parenthesized_and_not_combinations() {
    let pkt = packet_with(vec![
        layer("frame", vec![u64f("frame.number", 5)]),
        layer("tls", vec![u64f("tls.record.content_type", 23)]),
        layer("ip", vec![strf("ip.src", "192.168.1.10")]),
    ]);
    assert!(m(&pkt, "tls && (dns || ip)"));
    assert!(m(&pkt, "!(dns || http) && tls"));
    assert!(m(&pkt, "not (ip.src == 10.0.0.1)"));
    assert!(m(&pkt, "ip.src == 192.168.1.10 && tls.record.content_type == 23"));
    assert!(!m(&pkt, "ip.src == 192.168.1.10 && tls.record.content_type == 22"));
    assert!(m(&pkt, "(ip.src == 10.0.0.1) || (frame.number == 5)"));
}

#[test]
fn reference_style_filter_combo() {
    let pkt = sample_packet();
    assert!(m(
        &pkt,
        "(frame.number >= 1) && (tcp.flags.syn == true) && (tcp.payload contains \"HTTP\")"
    ));
    assert!(!m(&pkt, "tcp.dstport in {80, 8080} && tcp.dstport != 443"));
}

// ---------------------------------------------------------------------------
// Keyword case-insensitivity
// ---------------------------------------------------------------------------

#[test]
fn keywords_case_insensitive() {
    let pkt = packet_with(vec![layer(
        "http",
        vec![strf("http.host", "example.com"), u64f("http.content_length", 10)],
    )]);
    assert!(m(&pkt, "http.host CONTAINS \"example\""));
    assert!(m(&pkt, "http.host MATCHES \"^example\""));
    assert!(m(&pkt, "NOT http.host == \"nope\""));
    assert!(m(&pkt, "http.content_length IN {10 20}"));
    assert!(m(&pkt, "http.host == \"example.com\" AND http.content_length == 10"));
    assert!(m(&pkt, "http.host == \"nope\" OR http.content_length == 10"));
}

// ---------------------------------------------------------------------------
// Field-to-field comparisons
// ---------------------------------------------------------------------------

#[test]
fn field_to_field_comparison() {
    let pkt = sample_packet();
    assert!(!m(&pkt, "ip.src == ip.dst"));
    assert!(m(&pkt, "ip.src != ip.dst"));
    assert!(m(&pkt, "ip.len == frame.len"));
    assert!(m(&pkt, "tcp.srcport > tcp.dstport"));
    assert!(m(&pkt, "tcp.dstport < tcp.srcport"));
    // missing right-hand field -> false
    assert!(!m(&pkt, "ip.src == http.host"));
    assert!(!m(&pkt, "ip.src != http.host"));
}

#[test]
fn field_operand_errors() {
    assert!(CompiledFilter::compile("ip.src contains ip.dst").is_err());
    assert!(CompiledFilter::compile("ip.src matches ip.dst").is_err());
    assert!(CompiledFilter::compile("ip.src in ip.dst").is_err());
    match CompiledFilter::compile("ip.src == nope.nope").unwrap_err() {
        FilterError::UnknownField { name } => assert_eq!(name, "nope.nope"),
        other => panic!("expected UnknownField, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// String escapes
// ---------------------------------------------------------------------------

#[test]
fn string_escapes() {
    let pkt = packet_with(vec![layer(
        "http",
        vec![
            strf("http.host", "a\"b"),
            strf("http.user_agent", "line1\nline2"),
            strf("http.request.uri", "it's"),
        ],
    )]);
    assert!(m(&pkt, "http.host == \"a\\\"b\""));
    assert!(m(&pkt, "http.user_agent contains \"\\n\""));
    assert!(m(&pkt, "http.request.uri == 'it\\'s'"));
    assert!(m(&pkt, "http.request.uri contains \"\\'\""));
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[test]
fn unknown_dotted_field() {
    let err = CompiledFilter::compile("ip.nonexistent == 1").unwrap_err();
    assert_eq!(
        err,
        FilterError::UnknownField {
            name: "ip.nonexistent".to_string()
        }
    );
    assert_eq!(err.to_string(), "unknown field: ip.nonexistent");

    match CompiledFilter::compile("foo.bar.baz").unwrap_err() {
        FilterError::UnknownField { name } => assert_eq!(name, "foo.bar.baz"),
        other => panic!("expected UnknownField, got {other:?}"),
    }
}

#[test]
fn unknown_bare_identifier() {
    match CompiledFilter::compile("foobar").unwrap_err() {
        FilterError::Parse { message, position } => {
            assert_eq!(message, "unknown protocol: foobar");
            assert_eq!(position, 0);
        }
        other => panic!("expected Parse, got {other:?}"),
    }

    let src = "tcp && foobar";
    match CompiledFilter::compile(src).unwrap_err() {
        FilterError::Parse { message, position } => {
            assert_eq!(message, "unknown protocol: foobar");
            assert_eq!(position, src.find("foobar").unwrap());
        }
        other => panic!("expected Parse, got {other:?}"),
    }
}

#[test]
fn protocol_cannot_be_compared() {
    match CompiledFilter::compile("tcp == true").unwrap_err() {
        FilterError::Parse { message, position } => {
            assert!(message.contains("protocol name cannot be compared"), "{message}");
            assert_eq!(position, "tcp ".len());
        }
        other => panic!("expected Parse, got {other:?}"),
    }
}

#[test]
fn syntax_errors_carry_positions() {
    // missing operand after operator: position is end of input
    match CompiledFilter::compile("ip.src ==").unwrap_err() {
        FilterError::Parse { message, position } => {
            assert!(message.contains("expected operand"), "{message}");
            assert_eq!(position, "ip.src ==".len());
        }
        other => panic!("expected Parse, got {other:?}"),
    }

    // unclosed parenthesis
    match CompiledFilter::compile("(ip.src == 1").unwrap_err() {
        FilterError::Parse { message, position } => {
            assert!(message.contains("expected ')'"), "{message}");
            assert_eq!(position, "(ip.src == 1".len());
        }
        other => panic!("expected Parse, got {other:?}"),
    }

    // missing binop token
    assert!(CompiledFilter::compile("ip.src 192.168.1.1").is_err());
    // trailing junk
    match CompiledFilter::compile("ip.ttl == 64 99").unwrap_err() {
        FilterError::Parse { message, position } => {
            assert!(message.contains("unexpected token"), "{message}");
            assert_eq!(position, "ip.ttl == 64 ".len());
        }
        other => panic!("expected Parse, got {other:?}"),
    }
    // unterminated string literal
    match CompiledFilter::compile("http.host == \"abc").unwrap_err() {
        FilterError::Parse { message, position } => {
            assert!(message.contains("unterminated string"), "{message}");
            assert_eq!(position, "http.host == ".len());
        }
        other => panic!("expected Parse, got {other:?}"),
    }
    // bad operator / stray chars
    assert!(CompiledFilter::compile("ip.src = 1").is_err());
    assert!(CompiledFilter::compile("ip.src & ip.dst").is_err());
    assert!(CompiledFilter::compile("ip.src | ip.dst").is_err());
    assert!(CompiledFilter::compile("!").is_err());
    assert!(CompiledFilter::compile("()").is_err());
    assert!(CompiledFilter::compile("ip.src ==").is_err());
    assert!(CompiledFilter::compile("&&").is_err());
}

#[test]
fn empty_expression_is_parse_error() {
    for src in ["", "   ", "\t\n"] {
        match CompiledFilter::compile(src).unwrap_err() {
            FilterError::Parse { message, position } => {
                assert_eq!(message, "empty expression");
                assert_eq!(position, 0);
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }
}

#[test]
fn parse_error_display_format() {
    let err = FilterError::Parse {
        message: "boom".to_string(),
        position: 3,
    };
    assert_eq!(err.to_string(), "parse error at position 3: boom");
}

// ---------------------------------------------------------------------------
// API surface: source(), Clone, Debug
// ---------------------------------------------------------------------------

#[test]
fn source_is_preserved_verbatim() {
    let src = "  tcp && (ip.src == 192.168.1.10 || ip.dst == 10.0.0.5)  ";
    let f = CompiledFilter::compile(src).unwrap();
    assert_eq!(f.source(), src);
}

#[test]
fn clone_and_debug() {
    let f = CompiledFilter::compile("http.host matches \"^example\\.com$\"").unwrap();
    let g = f.clone();
    let pkt = packet_with(vec![layer("http", vec![strf("http.host", "example.com")])]);
    assert!(f.matches(&pkt));
    assert!(g.matches(&pkt));
    let dbg = format!("{:?}", f);
    assert!(dbg.contains("CompiledFilter"), "debug output: {dbg}");
    assert!(!dbg.is_empty());
}

// ---------------------------------------------------------------------------
// Performance sanity
// ---------------------------------------------------------------------------

#[test]
fn compile_once_evaluate_many() {
    let f = CompiledFilter::compile(
        "(tcp.dstport in {80, 443, 8080} && tcp.flags.syn == true) \
         || (http.host matches \"^ex.*\\.com$\" && http.request.uri contains \"api\") \
         && !(ip.ttl < 10)",
    )
    .unwrap();

    let mut matched = 0usize;
    for i in 0..1000u32 {
        let layers = if i % 2 == 0 {
            vec![
                layer("frame", vec![u64f("frame.number", i as u64 + 1)]),
                layer(
                    "ip",
                    vec![strf("ip.src", "192.168.1.10"), u64f("ip.ttl", 64)],
                ),
                layer(
                    "tcp",
                    vec![
                        u64f("tcp.dstport", 443),
                        boolf("tcp.flags.syn", true),
                    ],
                ),
            ]
        } else {
            vec![
                layer("frame", vec![u64f("frame.number", i as u64 + 1)]),
                layer(
                    "http",
                    vec![
                        strf("http.host", "example.com"),
                        strf("http.request.uri", "/api/v1"),
                    ],
                ),
            ]
        };
        let pkt = packet_with(layers);
        if f.matches(&pkt) {
            matched += 1;
        }
    }
    assert_eq!(matched, 1000);
}

#[test]
fn other_filters_unaffected_by_prior_compiles() {
    // No global state: compiling one filter must not affect another.
    let a = CompiledFilter::compile("tcp.dstport == 443").unwrap();
    let b = CompiledFilter::compile("http.host == \"example.com\"").unwrap();
    let pkt = sample_packet();
    assert!(a.matches(&pkt));
    assert!(!b.matches(&pkt));
    let c = CompiledFilter::compile("http.host == \"example.com\"").unwrap();
    let http_pkt = packet_with(vec![layer("http", vec![strf("http.host", "example.com")])]);
    assert!(c.matches(&http_pkt));
    assert!(!a.matches(&http_pkt));
}
