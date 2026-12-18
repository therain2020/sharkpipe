//! M14 dfilter parity tests: word operators, bitmasks, slices/subscripts,
//! `in` ranges, escapes/byte literals, functions, case-insensitive regex,
//! precedence, `compile_with_extra_fields`, and unknown-field suggestions.

use sharkpipe_core::filter::CompiledFilter;
use sharkpipe_core::{
    ExpertInfo, Field, FieldValue, FilterError, FrameMeta, Layer, Packet,
};

// ---------------------------------------------------------------------------
// Builders (same shapes as filter_tests.rs)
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

/// eth/ip/tcp frame: tcp.flags = 0x12 (SYN+ACK), payload = "GET / HTTP/1.1\r\n".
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
                u64f("tcp.port", 12345),
                u64f("tcp.port", 443),
                u64f("tcp.flags", 0x12),
                boolf("tcp.flags.syn", true),
                boolf("tcp.flags.ack", true),
                bytesf("tcp.payload", b"GET / HTTP/1.1\r\n"),
            ],
        ),
    ])
}

fn http_packet() -> Packet {
    packet_with(vec![layer(
        "http",
        vec![
            strf("http.host", "Example.COM"),
            strf("http.request.uri", "/index.html"),
            strf(
                "http.user_agent",
                "line1\nline2\tx\\y\"z",
            ),
        ],
    )])
}

fn dns_packet() -> Packet {
    packet_with(vec![layer(
        "dns",
        vec![
            strf("dns.qry.name", "example.com"),
            strf("dns.a", "93.184.216.34"),
            strf("dns.a", "2606:2800:220:1:248:1893:25c8:1946"),
        ],
    )])
}

fn data_packet() -> Packet {
    packet_with(vec![layer(
        "data",
        vec![bytesf("data.data", b"\x00GET\xff")],
    )])
}

fn range_packet() -> Packet {
    packet_with(vec![
        layer("frame", vec![u64f("frame.number", 7)]),
        layer(
            "tcp",
            vec![u64f("tcp.port", 8080), u64f("tcp.dstport", 8080)],
        ),
    ])
}

fn m(pkt: &Packet, expr: &str) -> bool {
    CompiledFilter::compile(expr)
        .unwrap_or_else(|e| panic!("compile failed for `{expr}`: {e}"))
        .matches(pkt)
}

// ---------------------------------------------------------------------------
// 1. Word comparison operators
// ---------------------------------------------------------------------------

#[test]
fn word_comparison_operators() {
    let pkt = sample_packet();
    assert!(m(&pkt, "ip.ttl eq 64"));
    assert!(m(&pkt, "ip.ttl EQ 64"));
    assert!(!m(&pkt, "ip.ttl eq 63"));
    assert!(m(&pkt, "ip.ttl ne 63"));
    assert!(!m(&pkt, "ip.ttl ne 64"));
    assert!(m(&pkt, "ip.ttl gt 63"));
    assert!(!m(&pkt, "ip.ttl gt 64"));
    assert!(m(&pkt, "ip.ttl lt 65"));
    assert!(!m(&pkt, "ip.ttl lt 64"));
    assert!(m(&pkt, "ip.ttl ge 64"));
    assert!(!m(&pkt, "ip.ttl ge 65"));
    assert!(m(&pkt, "ip.ttl le 64"));
    assert!(!m(&pkt, "ip.ttl le 63"));
    // word operators on strings
    let http = http_packet();
    assert!(m(&http, "http.host eq \"Example.COM\""));
    assert!(!m(&http, "http.host eq \"example.com\""));
    assert!(m(&http, "http.host ne \"example.com\""));
    assert!(!m(&http, "http.host ne \"Example.COM\""));
    // absent field with word operators is false, including ne
    assert!(!m(&pkt, "http.host eq \"x\""));
    assert!(!m(&pkt, "http.host ne \"x\""));
    // word operators inside boolean logic
    assert!(m(&pkt, "ip.ttl ge 60 && tcp.dstport eq 443"));
    assert!(!m(&pkt, "ip.ttl ge 70 || tcp.dstport lt 80"));
}

// ---------------------------------------------------------------------------
// 2. Bitmask operators & | ^
// ---------------------------------------------------------------------------

#[test]
fn bitmask_predicate_and_comparison() {
    let pkt = sample_packet(); // tcp.flags = 0x12
    // truthy when any masked bit is set
    assert!(m(&pkt, "tcp.flags & 0x02"));
    assert!(m(&pkt, "tcp.flags & 0x10"));
    assert!(!m(&pkt, "tcp.flags & 0x01"));
    assert!(!m(&pkt, "tcp.flags & 0x20"));
    // bitwise binds tighter than comparison
    assert!(m(&pkt, "tcp.flags & 0x02 == 2"));
    assert!(!m(&pkt, "tcp.flags & 0x02 == 0"));
    assert!(m(&pkt, "tcp.flags & 0x01 == 0"));
    assert!(m(&pkt, "tcp.flags & 0x10 == 0x10"));
    assert!(m(&pkt, "tcp.flags & 0x03 eq 2"));
    // | and ^
    assert!(m(&pkt, "tcp.flags | 0x01 == 0x13"));
    assert!(!m(&pkt, "tcp.flags | 0x01 == 0x12"));
    assert!(m(&pkt, "tcp.flags ^ 0x10 == 0x02"));
    assert!(m(&pkt, "tcp.flags ^ 0x12 == 0"));
    // & binds tighter than | inside a value expression
    assert!(m(&pkt, "tcp.flags & 0x10 | 0x01 == 0x11"));
    // left-associative chain of &
    assert!(m(&pkt, "tcp.flags & 0x12 & 0x02"));
    assert!(!m(&pkt, "tcp.flags & 0x12 & 0x01"));
    // parenthesized bitwise
    assert!(m(&pkt, "(tcp.flags & 0x02) == 2"));
    assert!(m(&pkt, "tcp.flags & (0x02 | 0x10) == 0x12"));
    // negated mask test
    assert!(m(&pkt, "!(tcp.flags & 0x01)"));
    assert!(!m(&pkt, "!(tcp.flags & 0x02)"));
    // decimal and hex masks equivalent
    assert!(m(&pkt, "tcp.flags & 16 == 16"));
}

#[test]
fn bitmask_type_errors() {
    // non-numeric catalog fields cannot be used with bitwise operators
    assert!(CompiledFilter::compile("ip.src & 0x01").is_err());
    assert!(CompiledFilter::compile("ip.src | ip.dst").is_err());
    assert!(CompiledFilter::compile("http.host ^ 1").is_err());
    assert!(CompiledFilter::compile("tcp.payload & 0xff").is_err());
    assert!(CompiledFilter::compile("tcp.flags & \"x\"").is_err());
    // bitwise without a numeric operand on the right
    assert!(CompiledFilter::compile("tcp.flags &").is_err());
}

// ---------------------------------------------------------------------------
// 3. Slices and subscripts
// ---------------------------------------------------------------------------

#[test]
fn slices_on_string_fields() {
    let pkt = sample_packet(); // frame.protocols = "eth:ip:tcp", ip.src = "192.168.1.10"
    assert!(m(&pkt, "frame.protocols[0:3] == \"eth\""));
    assert!(m(&pkt, "frame.protocols[4:6] == \"ip\""));
    assert!(m(&pkt, "frame.protocols[7:10] == \"tcp\""));
    assert!(!m(&pkt, "frame.protocols[0:3] == \"ip\""));
    // negative indices from the end
    assert!(m(&pkt, "frame.protocols[-3:] == \"tcp\""));
    assert!(m(&pkt, "frame.protocols[4:-1] == \"ip:tc\""));
    assert!(m(&pkt, "frame.protocols[-10:-6] == \"eth:\""));
    // omitted bounds
    assert!(m(&pkt, "frame.protocols[:3] == \"eth\""));
    assert!(m(&pkt, "frame.protocols[-100:] == \"eth:ip:tcp\"")); // clamped
    assert!(m(&pkt, "frame.protocols[100:] == \"\"")); // clamped, empty slice
    assert!(!m(&pkt, "frame.protocols[5:4] == \"\"")); // reversed range -> no value
    // single-index on a single-valued Str -> char
    assert!(m(&pkt, "frame.protocols[0] == \"e\""));
    assert!(m(&pkt, "frame.protocols[-1] == \"p\""));
    assert!(m(&pkt, "frame.protocols[3] == \":\""));
    // ip.src
    assert!(m(&pkt, "ip.src[0:3] == \"192\""));
    assert!(m(&pkt, "ip.src[-2:] == \"10\""));
    assert!(m(&pkt, "ip.src[3] == \".\""));
    assert!(m(&pkt, "ip.src[0:3] eq \"192\""));
    assert!(m(&pkt, "ip.src[0:3] != \"193\""));
    // slice compared with contains
    assert!(m(&pkt, "ip.src[0:7] contains \"192\""));
    // slice used as bare predicate is truthy when non-empty
    assert!(m(&pkt, "frame.protocols[0:3]"));
    assert!(!m(&pkt, "frame.protocols[100:]"));
}

#[test]
fn slices_and_subscripts_on_bytes_fields() {
    let pkt = sample_packet(); // tcp.payload = b"GET / HTTP/1.1\r\n" (16 bytes)
    assert!(m(&pkt, "tcp.payload[0:3] == \"GET\""));
    assert!(!m(&pkt, "tcp.payload[0:3] == \"POS\""));
    assert!(m(&pkt, "tcp.payload[4:5] == \"/\""));
    assert!(m(&pkt, "tcp.payload[-2:] == \"\\r\\n\""));
    assert!(m(&pkt, "tcp.payload[0:3] contains \"ET\""));
    // single byte index -> 1-byte value
    assert!(m(&pkt, "tcp.payload[0] == \"G\""));
    assert!(m(&pkt, "tcp.payload[4] == \"/\""));

    let data = data_packet(); // b"\x00GET\xff"
    assert!(m(&data, "data.data[0:4] == \"\\x00GET\""));
    assert!(m(&data, "data.data[1:4] == \"GET\""));
    assert!(m(&data, "data.data[4] == \"\\xff\""));
    assert!(m(&data, "data.data[-1] == \"\\xff\""));
    assert!(m(&data, "data.data[0:1] == \"\\x00\""));
}

#[test]
fn subscript_selects_occurrence_of_multi_valued_fields() {
    let pkt = sample_packet(); // tcp.port: [12345, 443]; tcp.dstport single (443)
    assert!(m(&pkt, "tcp.port[0] == 12345"));
    assert!(m(&pkt, "tcp.port[1] == 443"));
    assert!(m(&pkt, "tcp.port[-1] == 443"));
    assert!(m(&pkt, "tcp.port[-2] == 12345"));
    assert!(!m(&pkt, "tcp.port[2] == 443"));
    assert!(!m(&pkt, "tcp.port[-3] == 443"));
    // single-occurrence numeric field: [0] is the value itself
    assert!(m(&pkt, "tcp.dstport[0] == 443"));
    assert!(!m(&pkt, "tcp.dstport[1] == 443"));

    let dns = dns_packet();
    assert!(m(&dns, "dns.a[0] == 93.184.216.34"));
    assert!(m(&dns, "dns.a[1] == 2606:2800:220:1:248:1893:25c8:1946"));
    assert!(m(&dns, "dns.a[-1] == 2606:2800:220:1:248:1893:25c8:1946"));
    assert!(!m(&dns, "dns.a[-1] == 93.184.216.34"));
}

#[test]
fn slice_syntax_errors() {
    assert!(CompiledFilter::compile("ip.src[] == \"x\"").is_err());
    assert!(CompiledFilter::compile("ip.src[abc] == \"x\"").is_err());
    assert!(CompiledFilter::compile("ip.src[0:3").is_err());
    assert!(CompiledFilter::compile("ip.src[0]0").is_err());
    assert!(CompiledFilter::compile("ip.src[0:] == 1").is_ok());
}

// ---------------------------------------------------------------------------
// 4. `in` value sets with ranges
// ---------------------------------------------------------------------------

#[test]
fn in_with_range_values() {
    let pkt = range_packet(); // tcp.port = 8080
    assert!(m(&pkt, "tcp.port in {80 443 8000..8080}"));
    assert!(m(&pkt, "tcp.port in {80, 443, 8000..8080}"));
    assert!(!m(&pkt, "tcp.port in {80, 443, 8000..8079}"));
    // inclusive bounds
    assert!(m(&pkt, "tcp.port in {8080..8080}"));
    assert!(m(&pkt, "tcp.port in {8000..8080}"));
    assert!(!m(&pkt, "tcp.port in {8081..9000}"));
    assert!(m(&pkt, "tcp.port in {1..10000}"));
    // hex bounds
    assert!(m(&pkt, "tcp.port in {0x1f90..0x1f90}")); // 8080..8080
    assert!(m(&pkt, "tcp.port in {0x1f90..0x1f9f}"));
    assert!(!m(&pkt, "tcp.port in {0x1f91..0x1f9f}"));
    // eq with a range value set
    assert!(m(&pkt, "tcp.port == {80 8000..8080}"));
    assert!(!m(&pkt, "tcp.port == {80 8000..8079}"));
    // ne with ranges: no value may match
    assert!(m(&pkt, "tcp.port != {80 9000..9100}"));
    assert!(!m(&pkt, "tcp.port != {80 8000..9000}"));

    let sample = sample_packet(); // tcp.dstport = 443
    assert!(m(&sample, "tcp.dstport in {80, 443, 8000..8080}"));
    assert!(m(&sample, "tcp.dstport in {1..500}"));
    assert!(!m(&sample, "tcp.dstport in {1000..2000}"));
    assert!(m(&sample, "ip.ttl in {64..64}"));
    assert!(!m(&sample, "ip.ttl in {1..63}"));

    // multi-valued: any value within range (values 12345 and 443)
    assert!(m(&sample, "tcp.port in {100..9000}")); // 443 in range
    assert!(!m(&sample, "tcp.port in {1000..9000}")); // 12345 too high, 443 too low
    assert!(m(&sample, "tcp.port in {12000..13000}")); // 12345 in range
    assert!(!m(&sample, "tcp.port in {40000..41000}"));
    // absent field with range in
    assert!(!m(&sample, "http.content_length in {1..100}"));
}

#[test]
fn range_value_set_errors() {
    assert!(CompiledFilter::compile("tcp.dstport in {\"a\"..\"b\"}").is_err());
    assert!(CompiledFilter::compile("tcp.dstport in {1..}").is_err());
    assert!(CompiledFilter::compile("tcp.dstport in {..5}").is_err());
    assert!(CompiledFilter::compile("tcp.dstport > {1..5}").is_err());
}

// ---------------------------------------------------------------------------
// 5. Literals: hex, escapes, byte strings
// ---------------------------------------------------------------------------

#[test]
fn hex_and_string_escapes() {
    let pkt = sample_packet();
    assert!(m(&pkt, "ip.ttl == 0x40"));
    assert!(m(&pkt, "tcp.flags == 0x12"));
    assert!(m(&pkt, "frame.number == 0x1"));
    // \xNN escapes (< 0x80) work as characters in strings
    let http = http_packet(); // host = "Example.COM"
    assert!(m(&http, "http.host contains \"\\x2e\"")); // '.'
    assert!(m(&http, "http.host == \"Example\\x2eCOM\""));
    assert!(m(&http, "http.host contains \"\\x43OM\"")); // "COM"
    // \n \t \\ \" escapes: user agent = line1\nline2\tx\\y"z
    assert!(m(&http, "http.user_agent contains \"\\n\""));
    assert!(m(&http, "http.user_agent contains \"\\t\""));
    assert!(m(&http, "http.user_agent contains \"\\\\\"")); // backslash
    assert!(m(&http, "http.user_agent contains \"\\\"\"")); // quote
    assert!(m(&http, "http.user_agent contains \"\\x5c\"")); // 0x5c = backslash
    assert!(m(&http, "http.user_agent == \"line1\\nline2\\tx\\\\y\\\"z\""));
    // single-quoted literal with \\'
    let quote_pkt = packet_with(vec![layer("http", vec![strf("http.request.uri", "it's")])]);
    assert!(m(&quote_pkt, "http.request.uri == 'it\\'s'"));
    // invalid hex escape
    assert!(CompiledFilter::compile("http.host == \"\\xZZ\"").is_err());
    assert!(CompiledFilter::compile("http.host == \"\\x4\"").is_err());
}

#[test]
fn byte_literals_and_contains() {
    // Hex escapes < 0x80 in a byte field still match raw bytes.
    let pkt = sample_packet();
    assert!(m(&pkt, "tcp.payload contains \"\\x47\\x45\\x54\"")); // "GET"
    assert!(m(&pkt, "tcp.payload contains \"GET\""));
    assert!(m(&pkt, "tcp.payload contains \"\\r\\n\""));
    assert!(m(&pkt, "tcp.payload contains \"\\x20/\"")); // " /"

    // High bytes (>= 0x80) become byte literals.
    let data = data_packet(); // b"\x00GET\xff"
    assert!(m(&data, "data.data contains \"\\x00GET\""));
    assert!(m(&data, "data.data contains \"\\xff\""));
    assert!(m(&data, "data.data contains \"GET\\xff\""));
    assert!(m(&data, "data.data contains \"\\x00\\x47\\x45\\x54\\xff\""));
    assert!(!m(&data, "data.data contains \"\\xfe\""));
    assert!(m(&data, "data.data == \"\\x00GET\\xff\""));
    assert!(!m(&data, "data.data == \"\\x00GET\""));

    // Str field compared with a byte literal
    let pkt2 = packet_with(vec![layer("http", vec![strf("http.host", "abc")])]);
    assert!(m(&pkt2, "http.host == \"ab\\x63\""));
    assert!(!m(&pkt2, "http.host == \"ab\\xff\""));
}

#[test]
fn frame_contains_searches_all_field_payloads() {
    let pkt = sample_packet();
    // tcp.payload (Bytes) carries "GET / HTTP/1.1\r\n"
    assert!(m(&pkt, "frame contains \"GET / HTTP\""));
    assert!(m(&pkt, "frame contains \"HTTP/1.1\""));
    assert!(!m(&pkt, "frame contains \"POST\""));
    // searches Str fields too (ip.src)
    assert!(m(&pkt, "frame contains \"192.168\""));
    // matches variant
    assert!(m(&pkt, "frame matches \"HTTP/1\\\\.1\""));
    assert!(m(&pkt, "frame ~ \"HTTP/1\\\\.[01]\""));
    assert!(!m(&pkt, "frame matches \"^POST\""));
    // byte escapes in frame contains
    let data = data_packet();
    assert!(m(&data, "frame contains \"\\xff\""));
    assert!(m(&data, "frame contains \"\\x00GET\""));
    // frame still works as a protocol presence
    assert!(m(&pkt, "frame"));
    // non-contains operator on frame protocol name is still an error
    assert!(CompiledFilter::compile("frame == 1").is_err());
}

// ---------------------------------------------------------------------------
// 6. Functions: len, upper, lower
// ---------------------------------------------------------------------------

#[test]
fn functions_len_upper_lower() {
    let http = http_packet(); // host = "Example.COM" (11 chars), ua contains escapes
    assert!(m(&http, "len(http.host) == 11"));
    assert!(m(&http, "len(http.host) > 5"));
    assert!(!m(&http, "len(http.host) == 10"));
    assert!(m(&http, "lower(http.host) == \"example.com\""));
    assert!(m(&http, "lower(http.host) != \"Example.COM\""));
    assert!(m(&http, "upper(http.host) == \"EXAMPLE.COM\""));
    assert!(m(&http, "upper(http.host) contains \"COM\""));
    assert!(m(&http, "lower(http.host) contains \"example\""));
    // nested functions
    assert!(m(&http, "len(lower(http.host)) == 11"));
    assert!(m(&http, "upper(lower(http.host)) == \"EXAMPLE.COM\""));
    // bare function call is a truthy predicate
    assert!(m(&http, "lower(http.host)"));
    assert!(!m(&http, "upper(ip.ttl) == \"64\"")); // non-Str input yields nothing
    assert!(!m(&http, "len(ip.ttl) == 2"));

    let pkt = sample_packet();
    assert!(m(&pkt, "len(tcp.payload) == 16"));
    assert!(m(&pkt, "len(frame.protocols) == 10"));
    assert!(m(&pkt, "len(frame.protocols[0:3]) == 3"));
    assert!(m(&pkt, "lower(frame.protocols[4:6]) == \"ip\""));
    assert!(m(&pkt, "len(ip.src) == 12"));

    let data = data_packet();
    assert!(m(&data, "len(data.data) == 5"));
    assert!(m(&data, "len(data.data[0:4]) == 4"));

    // function errors
    assert!(CompiledFilter::compile("foo(http.host) == \"x\"").is_err());
    assert!(CompiledFilter::compile("len() == 1").is_err());
    assert!(CompiledFilter::compile("len(http.host == \"x\")").is_err());
}

// ---------------------------------------------------------------------------
// 7. Regex (`matches` / `~`) case-insensitive by default
// ---------------------------------------------------------------------------

#[test]
fn regex_is_case_insensitive_by_default() {
    let http = http_packet(); // host = "Example.COM"
    assert!(m(&http, "http.host matches \"example\""));
    assert!(m(&http, "http.host matches \"^example\\\\.com$\""));
    assert!(m(&http, "http.host ~ \"^EXAMPLE\""));
    assert!(m(&http, "http.host matches \"[Cc]om\""));
    // explicit (?-i) opts into case-sensitive matching
    assert!(!m(&http, "http.host matches \"(?-i)example\""));
    assert!(m(&http, "http.host matches \"(?-i)Example\""));
    // case-sensitive equality on == is unchanged
    assert!(!m(&http, "http.host == \"example.com\""));
    // regex on numeric display still works
    let pkt = sample_packet();
    assert!(m(&pkt, "ip.ttl matches \"6[0-9]\""));
    assert!(m(&pkt, "frame.number ~ \"^1$\""));
    // invalid regex still a parse error
    match CompiledFilter::compile("http.host matches \"[\"").unwrap_err() {
        FilterError::Parse { message, .. } => assert!(message.contains("invalid regex"), "{message}"),
        other => panic!("expected Parse, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 8. Operator precedence and associativity
// ---------------------------------------------------------------------------

#[test]
fn precedence_combinations() {
    let pkt = sample_packet(); // has frame/eth/ip/tcp, no tls/dns
    // !a && b
    assert!(m(&pkt, "!tls && tcp"));
    assert!(!m(&pkt, "!tcp && tls"));
    assert!(m(&pkt, "!(tls && tcp)"));
    assert!(m(&pkt, "tcp && !tls"));
    // a || b && c  ==  a || (b && c)
    assert!(m(&pkt, "tcp || tls && dns"));
    assert!(m(&pkt, "dns && tls || tcp"));
    assert!(!m(&pkt, "(tcp || tls) && dns"));
    // bitwise > comparison > && > ||
    assert!(m(&pkt, "tcp.flags & 0x0f == 0x02 && ip.ttl == 64"));
    assert!(!m(&pkt, "tcp.flags & 0x0f == 0x03 && ip.ttl == 64"));
    assert!(m(&pkt, "tcp.flags & 0x01 == 1 || ip.ttl == 64"));
    assert!(m(&pkt, "tcp.flags & 0x10 == 0x10 && !dns && ip.ttl > 60"));
    // p && q || r && s grouping
    assert!(m(&pkt, "tcp && ip || tls && dns"));
    assert!(!m(&pkt, "(tcp && ip || tls) && http"));
    // word and/or/not mix with symbols
    assert!(m(&pkt, "tcp and ip and !tls"));
    assert!(m(&pkt, "not (dns or tls)"));
    // parenthesized precedence override
    assert!(m(&pkt, "(ip.ttl == 64 || ip.ttl == 63) && tcp"));
    assert!(!m(&pkt, "(ip.ttl == 63 || ip.ttl == 62) && tcp"));
}

// ---------------------------------------------------------------------------
// 9. compile_with_extra_fields (schema-defined fields/protocols)
// ---------------------------------------------------------------------------

fn schema_packet() -> Packet {
    packet_with(vec![
        layer("frame", vec![u64f("frame.number", 9)]),
        layer(
            "myproto",
            vec![
                u64f("myproto.type", 5),
                strf("myproto.label", "Hello"),
            ],
        ),
    ])
}

fn schema_extra() -> Vec<String> {
    // Mix of field names (dotted) and protocol name (bare).
    vec![
        "myproto".to_string(),
        "myproto.type".to_string(),
        "myproto.label".to_string(),
        "myproto.other".to_string(),
    ]
}

#[test]
fn extra_fields_and_protocols_accepted_and_evaluated() {
    let pkt = schema_packet();
    let extra = schema_extra();
    let cm = |expr: &str| -> bool {
        CompiledFilter::compile_with_extra_fields(expr, &extra)
            .unwrap_or_else(|e| panic!("compile failed for `{expr}`: {e}"))
            .matches(&pkt)
    };
    // extra field
    assert!(cm("myproto.type == 5"));
    assert!(!cm("myproto.type == 6"));
    assert!(cm("myproto.label == \"Hello\""));
    assert!(cm("myproto.type in {4, 5}"));
    assert!(cm("myproto.type in {1..10}"));
    // bitwise on an extra (schema) field: type unknown at compile time -> allowed
    assert!(cm("myproto.type & 0x04 == 4"));
    assert!(cm("myproto.type & 0x02 == 0"));
    assert!(cm("myproto.type & 0x01 == 1"));
    // functions on extra fields
    assert!(cm("lower(myproto.label) == \"hello\""));
    assert!(cm("len(myproto.label) == 5"));
    // extra protocol presence (layer protocol string match)
    assert!(cm("myproto"));
    assert!(!cm("!myproto"));
    assert!(cm("myproto && myproto.type == 5"));
    assert!(cm("myproto && myproto.label contains \"ell\""));
    // extra field known at compile time but absent on the packet -> false
    assert!(!cm("myproto.other == 1"));
    assert!(!cm("myproto.other != 1"));
    assert!(!cm("myproto.other in {1..5}"));
    assert!(!cm("myproto.other"));
    // catalog fields still work when extra names are supplied
    assert!(cm("frame.number == 9"));
    assert!(cm("frame && myproto"));
    assert!(!cm("ip.src == 1.2.3.4"));

    // without extra names the same expressions are rejected
    assert!(CompiledFilter::compile("myproto.type == 5").is_err());
    match CompiledFilter::compile("myproto").unwrap_err() {
        FilterError::Parse { message, position } => {
            assert_eq!(message, "unknown protocol: myproto");
            assert_eq!(position, 0);
        }
        other => panic!("expected Parse, got {other:?}"),
    }
    // extra protocol layer present only via extra: bare protocol checks packet layers
    let other_pkt = packet_with(vec![layer("frame", vec![u64f("frame.number", 1)])]);
    let f = CompiledFilter::compile_with_extra_fields("myproto", &extra).unwrap();
    assert!(!f.matches(&other_pkt));
    // extra field absent on unrelated packet evaluates false (including !=)
    let f2 =
        CompiledFilter::compile_with_extra_fields("myproto.type != 5", &extra).unwrap();
    assert!(!f2.matches(&other_pkt));
    // suggestion includes extra fields
    match CompiledFilter::compile_with_extra_fields("myproto.typo == 1", &extra).unwrap_err() {
        FilterError::UnknownFieldWithSuggestion { name, suggestion } => {
            assert_eq!(name, "myproto.typo");
            assert_eq!(suggestion, "myproto.type");
        }
        other => panic!("expected suggestion error, got {other:?}"),
    }
    // compile_with_extra_fields keeps source()
    let f3 = CompiledFilter::compile_with_extra_fields("myproto.type == 5", &extra).unwrap();
    assert_eq!(f3.source(), "myproto.type == 5");
}

// ---------------------------------------------------------------------------
// 10. Error messages: unknown field suggestions
// ---------------------------------------------------------------------------

#[test]
fn unknown_field_suggestion_message() {
    // typo close to a catalog field of the same protocol
    match CompiledFilter::compile("ip.sr == 1").unwrap_err() {
        FilterError::UnknownFieldWithSuggestion { name, suggestion } => {
            assert_eq!(name, "ip.sr");
            assert_eq!(suggestion, "ip.src");
        }
        other => panic!("expected suggestion, got {other:?}"),
    }
    let e = CompiledFilter::compile("ip.sr == 1").unwrap_err();
    assert_eq!(e.to_string(), "unknown field: ip.sr (did you mean ip.src?)");
    assert!(e.to_string().contains("did you mean ip.src?"));

    // transposition is distance 2
    match CompiledFilter::compile("tcp.dstprot == 1").unwrap_err() {
        FilterError::UnknownFieldWithSuggestion { suggestion, .. } => {
            assert_eq!(suggestion, "tcp.dstport")
        }
        other => panic!("expected suggestion, got {other:?}"),
    }
    // suggestion also applies on the field-operand side of a comparison
    match CompiledFilter::compile("ip.ttl == ip.ttI").unwrap_err() {
        FilterError::UnknownFieldWithSuggestion { suggestion, .. } => {
            assert_eq!(suggestion, "ip.ttl")
        }
        other => panic!("expected suggestion, got {other:?}"),
    }

    // far-away names keep the plain UnknownField variant / message
    let far = CompiledFilter::compile("ip.nonexistent == 1").unwrap_err();
    assert_eq!(
        far,
        FilterError::UnknownField {
            name: "ip.nonexistent".to_string()
        }
    );
    assert_eq!(far.to_string(), "unknown field: ip.nonexistent");
    match CompiledFilter::compile("foo.bar.baz").unwrap_err() {
        FilterError::UnknownField { name } => assert_eq!(name, "foo.bar.baz"),
        other => panic!("expected UnknownField, got {other:?}"),
    }
    // unknown protocol errors are unchanged
    match CompiledFilter::compile("foobar").unwrap_err() {
        FilterError::Parse { message, position } => {
            assert_eq!(message, "unknown protocol: foobar");
            assert_eq!(position, 0);
        }
        other => panic!("expected Parse, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 11. Regression sanity: pre-existing behavior still intact
// ---------------------------------------------------------------------------

#[test]
fn regression_sanity() {
    let pkt = sample_packet();
    assert!(m(&pkt, "tcp.dstport == 443"));
    assert!(m(&pkt, "tcp.dstport in {80, 443, 8080}"));
    assert!(m(&pkt, "ip.src == 192.168.1.10"));
    assert!(m(&pkt, "eth.src == aa:bb:cc:dd:ee:ff"));
    assert!(m(&pkt, "tcp.flags.syn == true"));
    assert!(m(&pkt, "tcp.payload contains \"HTTP\""));
    assert!(m(&pkt, "ip.len == frame.len"));
    assert!(m(&pkt, "tcp.srcport > tcp.dstport"));
    assert!(!m(&pkt, "tcp.dstport != 443"));
    assert!(!m(&pkt, "http.host != \"x\""));
    assert!(m(&pkt, "!http.host"));
    assert!(m(&pkt, "tcp && ip && eth && frame"));
    assert!(m(&pkt, "(frame.number >= 1) && (tcp.payload contains \"GET\")"));
    // pre-existing parse errors
    assert!(CompiledFilter::compile("ip.src = 1").is_err());
    assert!(CompiledFilter::compile("ip.src & ip.dst").is_err());
    assert!(CompiledFilter::compile("ip.src | ip.dst").is_err());
    assert!(CompiledFilter::compile("tcp == true").is_err());
    assert!(CompiledFilter::compile("ip.src contains ip.dst").is_err());
    assert!(CompiledFilter::compile("tcp.dstport in 443").is_err());
    assert!(CompiledFilter::compile("").is_err());
    assert!(CompiledFilter::compile("   ").is_err());
    // source() preserved
    let f = CompiledFilter::compile("tcp.flags & 0x02 == 2").unwrap();
    assert_eq!(f.source(), "tcp.flags & 0x02 == 2");
    assert!(f.matches(&pkt));
}
