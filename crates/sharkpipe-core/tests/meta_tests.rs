use sharkpipe_core::capture::{Capture, CaptureError};
use sharkpipe_core::export::{export, ExportFormat, ExportRequest};
use sharkpipe_core::findings::{detect_findings, Finding};
use sharkpipe_core::flow::{Endpoint, FlowTable, FollowMode, TcpFlags, Transport};
use sharkpipe_core::invariants::check_invariants;
use sharkpipe_core::pcap::{read_frames, write_pcapng};
use sharkpipe_core::summary::summarize;
use sharkpipe_core::types::{Field, FieldValue, FrameMeta, Layer, Packet, RawFrame};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn field(name: &str, value: FieldValue) -> Field {
    let display = match &value {
        FieldValue::Bool(b) => b.to_string(),
        FieldValue::U64(v) => v.to_string(),
        FieldValue::I64(v) => v.to_string(),
        FieldValue::Float(v) => v.to_string(),
        FieldValue::Str(s) => s.clone(),
        FieldValue::Bytes(b) => format!("{} bytes", b.len()),
    };
    Field {
        name: name.to_string(),
        label: name.to_string(),
        value,
        display,
        protocol: String::new(),
    }
}

fn frame_layer(number: u32, captured_len: u32, protocols: &str) -> Layer {
    Layer {
        protocol: "frame".to_string(),
        name: "Frame".to_string(),
        start: 0,
        end: captured_len as usize,
        reassembled: false,
        fields: vec![
            field("frame.number", FieldValue::U64(number as u64)),
            field("frame.len", FieldValue::U64(captured_len as u64)),
            field("frame.protocols", FieldValue::Str(protocols.to_string())),
        ],
        expert: Vec::new(),
    }
}

/// Build a well-formed `Packet`: a synthetic `frame` layer spanning 0..cap_len
/// plus the given protocol layers auto-tiled over the frame bytes.
fn pkt(
    number: u32,
    ts_sec: i64,
    ts_nsec: u32,
    cap_len: u32,
    orig_len: u32,
    protos: &[(&str, Vec<Field>)],
) -> Packet {
    let cap = cap_len as usize;
    let protocols = protos
        .iter()
        .map(|(p, _)| *p)
        .collect::<Vec<_>>()
        .join(":");
    let mut layers = vec![frame_layer(number, cap_len, &protocols)];
    let n = protos.len();
    let mut pos = 0usize;
    for (i, (proto, fields)) in protos.iter().enumerate() {
        let end = if i + 1 == n {
            cap
        } else {
            (pos + 1).min(cap)
        };
        layers.push(Layer {
            protocol: proto.to_string(),
            name: proto.to_string(),
            start: pos,
            end,
            reassembled: false,
            fields: fields.clone(),
            expert: Vec::new(),
        });
        pos = end;
    }
    Packet {
        meta: FrameMeta {
            number,
            ts_sec,
            ts_nsec,
            captured_len: cap_len,
            original_len: orig_len,
            link_type: 1,
            interface_id: 0,
        },
        layers,
        info: format!("frame {}", number),
        expert: Vec::new(),
        consumed: cap,
        top_protocol: protos
            .last()
            .map(|(p, _)| p.to_string())
            .unwrap_or_else(|| "data".to_string()),
    }
}

fn finding(severity: &str, category: &str) -> Finding {
    Finding {
        severity: severity.to_string(),
        category: category.to_string(),
        title: format!("title for {}", category),
        frames: vec![1],
        detail: String::new(),
    }
}

fn check<'a>(
    report: &'a sharkpipe_core::invariants::InvariantReport,
    name: &str,
) -> &'a sharkpipe_core::invariants::InvariantCheck {
    report
        .checks
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("missing invariant check {}", name))
}

// ---------------------------------------------------------------------------
// Invariants
// ---------------------------------------------------------------------------

#[test]
fn invariants_ok_for_well_formed_frames() {
    let frames = vec![
        pkt(
            1,
            10,
            0,
            60,
            60,
            &[("eth", vec![]), ("ip", vec![]), ("tcp", vec![])],
        ),
        pkt(2, 11, 0, 40, 40, &[("eth", vec![]), ("data", vec![])]),
    ];
    let flows = FlowTable::new();
    let report = check_invariants(&frames, &flows);
    assert!(report.ok, "well-formed frames must pass: {:?}", report.checks);
    let names: Vec<&str> = report.checks.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "frame_numbers_contiguous",
            "bytes_accounted",
            "caplen_le_origlen",
            "layer_ranges_contiguous",
            "reassembled_layers",
            "reassembly_coverage",
        ]
    );
    for c in &report.checks {
        assert!(c.ok, "check {} failed: {}", c.name, c.detail);
    }
}

#[test]
fn invariants_ok_for_empty_capture() {
    let report = check_invariants(&[], &FlowTable::new());
    assert!(report.ok);
    assert!(check(&report, "frame_numbers_contiguous").ok);
    assert!(check(&report, "bytes_accounted").ok);
}

#[test]
fn invariants_fail_on_non_contiguous_frame_numbers() {
    let frames = vec![
        pkt(1, 0, 0, 20, 20, &[("data", vec![])]),
        pkt(3, 0, 0, 20, 20, &[("data", vec![])]),
    ];
    let report = check_invariants(&frames, &FlowTable::new());
    assert!(!report.ok);
    assert!(!check(&report, "frame_numbers_contiguous").ok);
    assert!(check(&report, "bytes_accounted").ok);
    // Frame 0 is also invalid (1-based numbering).
    let frames0 = vec![pkt(0, 0, 0, 20, 20, &[("data", vec![])])];
    let report = check_invariants(&frames0, &FlowTable::new());
    assert!(!report.ok);
    assert!(!check(&report, "frame_numbers_contiguous").ok);
}

#[test]
fn invariants_fail_when_consumed_differs_from_captured_len() {
    let mut p = pkt(1, 0, 0, 50, 50, &[("data", vec![])]);
    p.consumed = 42;
    let report = check_invariants(&[p], &FlowTable::new());
    assert!(!report.ok);
    let c = check(&report, "bytes_accounted");
    assert!(!c.ok);
    assert!(c.detail.contains("frame 1"), "detail: {}", c.detail);
    // Other checks unaffected.
    assert!(check(&report, "frame_numbers_contiguous").ok);
    assert!(check(&report, "caplen_le_origlen").ok);
    assert!(check(&report, "layer_ranges_contiguous").ok);
}

#[test]
fn invariants_fail_when_captured_len_exceeds_original_len() {
    let frames = vec![
        pkt(1, 0, 0, 20, 20, &[("data", vec![])]),
        pkt(2, 0, 0, 30, 25, &[("data", vec![])]),
    ];
    let report = check_invariants(&frames, &FlowTable::new());
    assert!(!report.ok);
    let c = check(&report, "caplen_le_origlen");
    assert!(!c.ok);
    assert!(c.detail.contains("frame 2"), "detail: {}", c.detail);
    // A truncated frame (captured < original) is fine.
    let trunc = vec![pkt(1, 0, 0, 20, 60, &[("data", vec![])])];
    let report = check_invariants(&trunc, &FlowTable::new());
    assert!(report.ok, "{:?}", report.checks);
}

#[test]
fn invariants_fail_on_non_tiling_layer_ranges() {
    let flows = FlowTable::new();

    // Gap between layers: eth ends at 10, data starts at 14.
    let mut p = pkt(1, 0, 0, 30, 30, &[("eth", vec![]), ("data", vec![])]);
    assert_eq!(p.layers.len(), 3); // frame, eth, data
    p.layers[2].start = 14;
    p.layers[2].end = 30;
    let report = check_invariants(&[p], &flows);
    assert!(!report.ok);
    assert!(!check(&report, "layer_ranges_contiguous").ok);

    // Overlapping layers: data starts before eth ends.
    let mut p = pkt(1, 0, 0, 30, 30, &[("eth", vec![]), ("data", vec![])]);
    p.layers[2].start = 0;
    p.layers[2].end = 30;
    let report = check_invariants(&[p], &flows);
    assert!(!report.ok);
    assert!(!check(&report, "layer_ranges_contiguous").ok);

    // Layers do not start at 0.
    let mut p = pkt(1, 0, 0, 30, 30, &[("eth", vec![]), ("data", vec![])]);
    p.layers[1].start = 2;
    p.layers[1].end = 12;
    p.layers[2].start = 12;
    p.layers[2].end = 30;
    let report = check_invariants(&[p], &flows);
    assert!(!report.ok);
    assert!(!check(&report, "layer_ranges_contiguous").ok);

    // Layers stop short of the frame (trailing bytes unaccounted).
    let mut p = pkt(1, 0, 0, 30, 30, &[("eth", vec![]), ("data", vec![])]);
    p.layers[2].end = 25;
    let report = check_invariants(&[p], &flows);
    assert!(!report.ok);
    assert!(!check(&report, "layer_ranges_contiguous").ok);

    // Layer extends beyond captured_len.
    let mut p = pkt(1, 0, 0, 30, 30, &[("eth", vec![]), ("data", vec![])]);
    p.layers[2].end = 31;
    let report = check_invariants(&[p], &flows);
    assert!(!report.ok);
    assert!(!check(&report, "layer_ranges_contiguous").ok);

    // The synthetic frame layer spanning the whole frame does NOT count as a
    // tiling violation (it is excluded from the check).
    let p = pkt(1, 0, 0, 30, 30, &[("eth", vec![]), ("data", vec![])]);
    let report = check_invariants(&[p], &flows);
    assert!(report.ok, "{:?}", report.checks);
}

#[test]
fn invariants_reassembly_coverage_is_informational() {
    let frames = vec![pkt(1, 0, 0, 20, 20, &[("data", vec![])])];
    let mut flows = FlowTable::new();
    let a = Endpoint::v4([10, 0, 0, 1], 80);
    let b = Endpoint::v4([10, 0, 0, 2], 50000);
    // Two segments separated by a gap -> 1 reassembly gap.
    flows.register_tcp(1, 1.0, a, b, 1000, TcpFlags::default(), b"AAAA", 60);
    flows.register_tcp(2, 1.1, a, b, 1010, TcpFlags::default(), b"BBBB", 60);
    let report = check_invariants(&frames, &flows);
    assert!(report.ok, "gaps are informational and must not fail the gate");
    let c = check(&report, "reassembly_coverage");
    assert!(c.ok);
    assert!(c.detail.contains("1 streams"), "detail: {}", c.detail);
    assert!(c.detail.contains("1 reassembly gaps"), "detail: {}", c.detail);
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------

#[test]
fn summarize_counts_protocols_bytes_pct_and_ordering() {
    let frames = vec![
        pkt(
            1,
            100,
            0,
            100,
            100,
            &[("eth", vec![]), ("ip", vec![]), ("tcp", vec![])],
        ),
        pkt(
            2,
            100,
            500_000_000,
            200,
            200,
            &[("eth", vec![]), ("ip", vec![]), ("udp", vec![])],
        ),
        pkt(
            3,
            101,
            250_000_000,
            300,
            300,
            &[("eth", vec![]), ("ip", vec![]), ("udp", vec![])],
        ),
    ];
    let mut flows = FlowTable::new();
    let a = Endpoint::v4([10, 0, 0, 1], 1234);
    let b = Endpoint::v4([10, 0, 0, 2], 80);
    flows.register_tcp(1, 100.0, a, b, 1, TcpFlags::default(), &[], 100);
    flows.register_udp(2, 100.5, a, b, b"x", 200);
    let findings = vec![finding("low", "cat_a"), finding("info", "cat_b")];

    let s = summarize(&frames, &flows, &findings);
    assert_eq!(s.frames, 3);
    assert_eq!(s.bytes, 600);
    assert_eq!(s.first_ts, 100.0);
    assert_eq!(s.last_ts, 101.25);
    assert_eq!(s.duration_s, 1.25);
    assert_eq!(s.streams, 2);
    assert_eq!(s.findings_count, 2);

    let names: Vec<&str> = s.protocols.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["frame", "eth", "ip", "udp", "tcp"]);

    let get = |name: &str| s.protocols.iter().find(|p| p.name == name).unwrap();
    assert_eq!(get("frame").frames, 3);
    assert_eq!(get("frame").bytes, 600);
    assert_eq!(get("frame").pct, 100.0);
    assert_eq!(get("eth").frames, 3);
    assert_eq!(get("eth").bytes, 600);
    assert_eq!(get("eth").pct, 100.0);
    assert_eq!(get("ip").frames, 3);
    assert_eq!(get("udp").frames, 2);
    assert_eq!(get("udp").bytes, 500);
    assert_eq!(get("udp").pct, 66.7);
    assert_eq!(get("tcp").frames, 1);
    assert_eq!(get("tcp").bytes, 100);
    assert_eq!(get("tcp").pct, 33.3);
}

#[test]
fn summarize_empty_capture() {
    let s = summarize(&[], &FlowTable::new(), &[]);
    assert_eq!(s.frames, 0);
    assert_eq!(s.bytes, 0);
    assert_eq!(s.duration_s, 0.0);
    assert_eq!(s.first_ts, 0.0);
    assert_eq!(s.last_ts, 0.0);
    assert!(s.protocols.is_empty());
    assert_eq!(s.streams, 0);
    assert_eq!(s.findings_count, 0);
}

#[test]
fn summarize_and_findings_are_json_deterministic() {
    let frames = vec![
        pkt(
            1,
            1,
            0,
            60,
            60,
            &[("tcp", vec![field("tcp.flags.rst", FieldValue::Bool(true))])],
        ),
        pkt(2, 2, 0, 80, 80, &[("dns", vec![field("dns.flags.rcode", FieldValue::U64(3))])]),
    ];
    let flows = FlowTable::new();

    let f1 = detect_findings(&frames, &flows);
    let f2 = detect_findings(&frames, &flows);
    let j1 = serde_json::to_string(&f1).unwrap();
    let j2 = serde_json::to_string(&f2).unwrap();
    assert_eq!(j1, j2);

    let s1 = summarize(&frames, &flows, &f1);
    let s2 = summarize(&frames, &flows, &f2);
    let sj1 = serde_json::to_string(&s1).unwrap();
    let sj2 = serde_json::to_string(&s2).unwrap();
    assert_eq!(sj1, sj2);
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

fn findings_fixture() -> Vec<Packet> {
    vec![
        // 1: tcp retransmission
        pkt(
            1,
            1,
            0,
            60,
            60,
            &[(
                "tcp",
                vec![field("tcp.analysis.retransmission", FieldValue::Bool(true))],
            )],
        ),
        // 2: TCP RST
        pkt(
            2,
            1,
            0,
            60,
            60,
            &[("tcp", vec![field("tcp.flags.rst", FieldValue::Bool(true))])],
        ),
        // 3: DNS NXDOMAIN (rcode 3)
        pkt(
            3,
            1,
            0,
            80,
            80,
            &[("dns", vec![field("dns.flags.rcode", FieldValue::U64(3))])],
        ),
        // 4: DNS SERVFAIL (rcode 2)
        pkt(
            4,
            1,
            0,
            80,
            80,
            &[("dns", vec![field("dns.flags.rcode", FieldValue::U64(2))])],
        ),
        // 5: TLS ClientHello with deprecated version, no SNI, on port 443
        pkt(
            5,
            1,
            0,
            100,
            100,
            &[
                ("tcp", vec![field("tcp.dstport", FieldValue::U64(443))]),
                (
                    "tls",
                    vec![
                        field("tls.handshake.type", FieldValue::U64(1)),
                        field("tls.handshake.version", FieldValue::Str("0x0301".into())),
                    ],
                ),
            ],
        ),
        // 6: healthy TLS 1.2 ClientHello with SNI on 443 -> no finding
        pkt(
            6,
            1,
            0,
            120,
            120,
            &[
                ("tcp", vec![field("tcp.dstport", FieldValue::U64(443))]),
                (
                    "tls",
                    vec![
                        field("tls.handshake.type", FieldValue::U64(1)),
                        field("tls.handshake.version", FieldValue::Str("0x0303".into())),
                        field(
                            "tls.handshake.extensions_server_name",
                            FieldValue::Str("example.com".into()),
                        ),
                    ],
                ),
            ],
        ),
        // 7: cleartext HTTP with Basic auth
        pkt(
            7,
            1,
            0,
            200,
            200,
            &[(
                "http",
                vec![field(
                    "http.authorization",
                    FieldValue::Str("Basic dXNlcjpwYXNz".into()),
                )],
            )],
        ),
        // 8: ICMP destination unreachable
        pkt(
            8,
            1,
            0,
            70,
            70,
            &[("icmp", vec![field("icmp.type", FieldValue::U64(3))])],
        ),
        // 9: bad IP checksum
        pkt(
            9,
            1,
            0,
            60,
            60,
            &[("ip", vec![field("ip.checksum.status", FieldValue::U64(0))])],
        ),
        // 10: truncated frame
        pkt(10, 1, 0, 30, 100, &[("data", vec![])]),
        // 11: ClientHello without SNI on a non-443 port -> not flagged
        pkt(
            11,
            1,
            0,
            90,
            90,
            &[
                ("tcp", vec![field("tcp.dstport", FieldValue::U64(8443))]),
                (
                    "tls",
                    vec![
                        field("tls.handshake.type", FieldValue::U64(1)),
                        field("tls.handshake.version", FieldValue::Str("0x0303".into())),
                    ],
                ),
            ],
        ),
        // 12: ServerHello on 443 without SNI field -> not flagged (type != 1)
        pkt(
            12,
            1,
            0,
            90,
            90,
            &[
                ("tcp", vec![field("tcp.srcport", FieldValue::U64(443))]),
                (
                    "tls",
                    vec![
                        field("tls.handshake.type", FieldValue::U64(2)),
                        field("tls.handshake.version", FieldValue::Str("0x0303".into())),
                    ],
                ),
            ],
        ),
    ]
}

#[test]
fn detect_findings_categories_severity_frames_and_order() {
    let frames = findings_fixture();
    let findings = detect_findings(&frames, &FlowTable::new());

    // Order: medium -> low -> info, then category name ascending.
    let cats: Vec<&str> = findings.iter().map(|f| f.category.as_str()).collect();
    assert_eq!(
        cats,
        vec![
            "checksum_bad",
            "dns_servfail",
            "http_basic_auth",
            "tcp_retransmission",
            "tls_deprecated_version",
            "tls_no_sni",
            "dns_nxdomain",
            "http_cleartext",
            "icmp_unreachable",
            "tcp_rst",
            "truncated_capture",
        ]
    );

    let get = |cat: &str| {
        findings
            .iter()
            .find(|f| f.category == cat)
            .unwrap_or_else(|| panic!("missing finding {}", cat))
    };

    assert_eq!(get("tcp_retransmission").severity, "low");
    assert_eq!(get("tcp_retransmission").frames, vec![1]);
    assert_eq!(get("tcp_rst").severity, "info");
    assert_eq!(get("tcp_rst").frames, vec![2]);
    assert_eq!(get("dns_nxdomain").severity, "info");
    assert_eq!(get("dns_nxdomain").frames, vec![3]);
    assert_eq!(get("dns_servfail").severity, "low");
    assert_eq!(get("dns_servfail").frames, vec![4]);
    assert_eq!(get("tls_deprecated_version").severity, "low");
    assert_eq!(get("tls_deprecated_version").frames, vec![5]);
    assert_eq!(get("tls_no_sni").severity, "low");
    assert_eq!(get("tls_no_sni").frames, vec![5]);
    assert_eq!(get("http_cleartext").severity, "info");
    assert_eq!(get("http_cleartext").frames, vec![7]);
    assert_eq!(get("http_basic_auth").severity, "low");
    assert_eq!(get("http_basic_auth").frames, vec![7]);
    assert_eq!(get("icmp_unreachable").severity, "info");
    assert_eq!(get("icmp_unreachable").frames, vec![8]);
    assert_eq!(get("checksum_bad").severity, "low");
    assert_eq!(get("checksum_bad").frames, vec![9]);
    assert_eq!(get("truncated_capture").severity, "info");
    assert_eq!(get("truncated_capture").frames, vec![10]);

    // Every title/detail is populated and the list is deterministic.
    for f in &findings {
        assert!(!f.title.is_empty(), "empty title on {}", f.category);
        assert!(!f.detail.is_empty(), "empty detail on {}", f.category);
    }
    let again = detect_findings(&frames, &FlowTable::new());
    assert_eq!(
        serde_json::to_string(&findings).unwrap(),
        serde_json::to_string(&again).unwrap()
    );
}

#[test]
fn detect_findings_clean_frames_and_empty_capture() {
    let frames = findings_fixture();
    // Frames 6, 11 and 12 are healthy in every category.
    let clean: Vec<Packet> = frames
        .into_iter()
        .filter(|p| matches!(p.meta.number, 6 | 11 | 12))
        .collect();
    assert_eq!(clean.len(), 3);
    let findings = detect_findings(&clean, &FlowTable::new());
    assert!(findings.is_empty(), "unexpected findings: {:?}", findings);

    let empty = detect_findings(&[], &FlowTable::new());
    assert!(empty.is_empty());
}

#[test]
fn detect_findings_caps_frame_list_but_counts_all() {
    let frames: Vec<Packet> = (1..=25)
        .map(|n| {
            pkt(
                n,
                1,
                0,
                60,
                60,
                &[(
                    "tcp",
                    vec![field("tcp.analysis.retransmission", FieldValue::Bool(true))],
                )],
            )
        })
        .collect();
    let findings = detect_findings(&frames, &FlowTable::new());
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.category, "tcp_retransmission");
    assert_eq!(f.frames.len(), 20);
    assert_eq!(f.frames, (1..=20).collect::<Vec<u32>>());
    assert!(f.detail.contains("25"), "detail: {}", f.detail);
}

#[test]
fn detect_findings_icmpv6_unreachable_and_tcp_checksum() {
    let frames = vec![
        pkt(
            1,
            1,
            0,
            60,
            60,
            &[("icmpv6", vec![field("icmpv6.type", FieldValue::U64(1))])],
        ),
        pkt(
            2,
            1,
            0,
            60,
            60,
            &[("tcp", vec![field("tcp.checksum.status", FieldValue::U64(0))])],
        ),
        pkt(
            3,
            1,
            0,
            60,
            60,
            &[("udp", vec![field("udp.checksum.status", FieldValue::U64(0))])],
        ),
    ];
    let findings = detect_findings(&frames, &FlowTable::new());
    let get = |cat: &str| {
        findings
            .iter()
            .find(|f| f.category == cat)
            .unwrap_or_else(|| panic!("missing finding {}", cat))
    };
    assert_eq!(get("icmp_unreachable").frames, vec![1]);
    assert_eq!(get("checksum_bad").frames, vec![2, 3]);
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

fn temp_path(tag: &str) -> String {
    std::env::temp_dir()
        .join(format!("sharkpipe_meta_test_{}_{}", std::process::id(), tag))
        .display()
        .to_string()
}

struct TempFile(String);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn raw_frame(number: u32, ts_sec: i64, ts_nsec: u32, payload: &[u8], orig_len: u32) -> RawFrame {
    // 12 zero bytes + unknown ethertype (0x9999) + payload so dissectors emit
    // eth + data regardless of higher-layer support.
    let mut data = vec![0u8; 12];
    data.extend_from_slice(&[0x99, 0x99]);
    data.extend_from_slice(payload);
    RawFrame {
        number,
        ts_sec,
        ts_nsec,
        captured_len: data.len() as u32,
        original_len: orig_len,
        link_type: 1,
        interface_id: 0,
        data,
    }
}

fn export_fixture() -> (Vec<RawFrame>, Capture) {
    let raws = vec![
        raw_frame(1, 1_700_000_000, 123_456_789, b"AAAAAA", 20), // 20 bytes, full
        raw_frame(2, 1_700_000_001, 0, b"BBBBBBBB", 60),         // 20/60 truncated
        raw_frame(3, 1_700_000_002, 500, b"CCCC", 18),           // 18 bytes, full
    ];
    let bytes = write_pcapng(&raws);
    let capture = Capture::from_bytes("mem", &bytes).expect("capture from pcapng bytes");
    (raws, capture)
}

#[test]
fn export_pcapng_selection_roundtrip() {
    let (raws, capture) = export_fixture();
    assert_eq!(capture.raw.len(), 3);
    assert_eq!(capture.frames.len(), 3);
    assert_eq!(capture.frames[0].meta.number, 1);
    assert_eq!(capture.frames[2].meta.number, 3);

    // Export frames 2 and 3.
    let path = temp_path("selection.pcapng");
    let _guard = TempFile(path.clone());
    let sel: &[u32] = &[2, 3];
    let res = export(
        &capture,
        &ExportRequest {
            format: ExportFormat::Pcapng,
            path: &path,
            selection: Some(sel),
            stream: None,
            fields: None,
            mode: FollowMode::Ascii,
            limit: None,
        },
    )
    .unwrap();
    assert_eq!(res.path, path);

    let written = std::fs::read(&path).unwrap();
    assert_eq!(res.bytes_written, written.len());

    let reread = read_frames(&written).unwrap();
    assert_eq!(reread.len(), 2);
    assert_eq!(reread[0].number, 1); // renumbered on read
    assert_eq!(reread[1].number, 2);
    assert_eq!(reread[0].data, raws[1].data);
    assert_eq!(reread[0].ts_sec, raws[1].ts_sec);
    assert_eq!(reread[0].ts_nsec, raws[1].ts_nsec);
    assert_eq!(reread[0].original_len, 60);
    assert_eq!(reread[0].link_type, 1);
    assert_eq!(reread[0].captured_len, raws[1].data.len() as u32);
    assert_eq!(reread[1].data, raws[2].data);
    assert_eq!(reread[1].ts_sec, raws[2].ts_sec);
    assert_eq!(reread[1].ts_nsec, raws[2].ts_nsec);
    assert_eq!(reread[1].original_len, 18);

    // Export everything (selection None).
    let all_path = temp_path("all.pcapng");
    let _guard_all = TempFile(all_path.clone());
    export(
        &capture,
        &ExportRequest {
            format: ExportFormat::Pcapng,
            path: &all_path,
            selection: None,
            stream: None,
            fields: None,
            mode: FollowMode::Ascii,
            limit: None,
        },
    )
    .unwrap();
    let all = read_frames(&std::fs::read(&all_path).unwrap()).unwrap();
    assert_eq!(all.len(), 3);
    for (got, want) in all.iter().zip(raws.iter()) {
        assert_eq!(got.data, want.data);
        assert_eq!(got.ts_sec, want.ts_sec);
        assert_eq!(got.ts_nsec, want.ts_nsec);
        assert_eq!(got.original_len, want.original_len);
    }

    // Out-of-range / zero selection ids are dropped.
    let bad_path = temp_path("badsel.pcapng");
    let _guard_bad = TempFile(bad_path.clone());
    let bad_sel: &[u32] = &[0, 2, 99];
    export(
        &capture,
        &ExportRequest {
            format: ExportFormat::Pcapng,
            path: &bad_path,
            selection: Some(bad_sel),
            stream: None,
            fields: None,
            mode: FollowMode::Ascii,
            limit: None,
        },
    )
    .unwrap();
    let bad = read_frames(&std::fs::read(&bad_path).unwrap()).unwrap();
    assert_eq!(bad.len(), 1);
    assert_eq!(bad[0].data, raws[1].data);
}

#[test]
fn export_json_with_explicit_fields() {
    let (_raws, capture) = export_fixture();
    let fields: Vec<String> = ["frame.number", "frame.protocols", "frame.len", "info"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let path = temp_path("out.json");
    let _guard = TempFile(path.clone());
    let sel: &[u32] = &[1, 3];
    let res = export(
        &capture,
        &ExportRequest {
            format: ExportFormat::Json,
            path: &path,
            selection: Some(sel),
            stream: None,
            fields: Some(&fields),
            mode: FollowMode::Ascii,
            limit: None,
        },
    )
    .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(res.bytes_written, bytes.len());

    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["frame"], 1);
    assert_eq!(arr[1]["frame"], 3);

    let f0 = arr[0]["fields"].as_object().unwrap();
    assert_eq!(f0.len(), 4);
    assert_eq!(f0["frame.number"], "1");
    assert_eq!(f0["frame.len"], "20");
    let expected_protocols = capture.frames[0].display("frame.protocols").unwrap();
    assert!(!expected_protocols.is_empty());
    assert_eq!(f0["frame.protocols"], expected_protocols);
    assert!(
        f0["frame.protocols"].as_str().unwrap().contains("eth"),
        "protocols: {}",
        f0["frame.protocols"]
    );
    assert!(f0["info"].is_string());

    let f1 = arr[1]["fields"].as_object().unwrap();
    assert_eq!(f1["frame.number"], "3");
    assert_eq!(f1["frame.len"], "18");
}

#[test]
fn export_csv_with_explicit_fields() {
    let (_raws, capture) = export_fixture();
    let fields: Vec<String> = ["frame.number", "frame.protocols", "frame.len", "info"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let path = temp_path("out.csv");
    let _guard = TempFile(path.clone());
    export(
        &capture,
        &ExportRequest {
            format: ExportFormat::Csv,
            path: &path,
            selection: None,
            stream: None,
            fields: Some(&fields),
            mode: FollowMode::Ascii,
            limit: None,
        },
    )
    .unwrap();
    let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], "frame.number,frame.protocols,frame.len,info");
    assert!(lines[1].starts_with("1,"), "line: {}", lines[1]);
    assert!(lines[1].contains(",20,"), "line: {}", lines[1]);
    assert!(lines[2].starts_with("2,"), "line: {}", lines[2]);
    assert!(lines[2].contains(",60,"), "line: {}", lines[2]);
    assert!(lines[3].starts_with("3,"), "line: {}", lines[3]);
    assert!(lines[3].contains(",18,"), "line: {}", lines[3]);
    assert!(text.ends_with('\n'));
}

#[test]
fn export_findings_matches_capture_findings() {
    let (_raws, capture) = export_fixture();
    // Frame 2 is captured 20 of 60 bytes -> truncated_capture is detected.
    assert!(
        capture.findings.iter().any(|f| f.category == "truncated_capture"),
        "expected truncated_capture finding, got: {:?}",
        capture.findings
    );
    let tc = capture
        .findings
        .iter()
        .find(|f| f.category == "truncated_capture")
        .unwrap();
    assert_eq!(tc.frames, vec![2]);

    let path = temp_path("findings.json");
    let _guard = TempFile(path.clone());
    let res = export(
        &capture,
        &ExportRequest {
            format: ExportFormat::Findings,
            path: &path,
            selection: None,
            stream: None,
            fields: None,
            mode: FollowMode::Ascii,
            limit: None,
        },
    )
    .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(res.bytes_written, bytes.len());
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v.is_array());
    assert_eq!(v, serde_json::to_value(&capture.findings).unwrap());
    let cats: Vec<&str> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["category"].as_str().unwrap())
        .collect();
    assert_eq!(cats, vec!["truncated_capture"]);
    assert_eq!(v[0]["frames"], serde_json::json!([2]));
    assert_eq!(v[0]["severity"], "info");
}

#[test]
fn export_stream_errors_without_flow() {
    let (_raws, capture) = export_fixture();

    // No stream index provided.
    let path1 = temp_path("stream_missing_index.txt");
    let _guard1 = TempFile(path1.clone());
    let err = export(
        &capture,
        &ExportRequest {
            format: ExportFormat::Stream,
            path: &path1,
            selection: None,
            stream: None,
            fields: None,
            mode: FollowMode::Ascii,
            limit: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, CaptureError::Argument(_)), "got: {:?}", err);
    assert!(!std::path::Path::new(&path1).exists());

    // Unknown stream index.
    let path2 = temp_path("stream_unknown.txt");
    let _guard2 = TempFile(path2.clone());
    let err = export(
        &capture,
        &ExportRequest {
            format: ExportFormat::Stream,
            path: &path2,
            selection: None,
            stream: Some(7),
            fields: None,
            mode: FollowMode::Ascii,
            limit: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, CaptureError::Argument(_)), "got: {:?}", err);
    assert!(!std::path::Path::new(&path2).exists());
}

#[test]
fn export_format_parse_and_as_str() {
    assert_eq!(ExportFormat::parse("pcapng"), Some(ExportFormat::Pcapng));
    assert_eq!(ExportFormat::parse("pcap"), Some(ExportFormat::Pcapng));
    assert_eq!(ExportFormat::parse("PCAPNG"), Some(ExportFormat::Pcapng));
    assert_eq!(ExportFormat::parse("stream"), Some(ExportFormat::Stream));
    assert_eq!(ExportFormat::parse("text"), Some(ExportFormat::Stream));
    assert_eq!(ExportFormat::parse("json"), Some(ExportFormat::Json));
    assert_eq!(ExportFormat::parse("Json"), Some(ExportFormat::Json));
    assert_eq!(ExportFormat::parse("csv"), Some(ExportFormat::Csv));
    assert_eq!(ExportFormat::parse("findings"), Some(ExportFormat::Findings));
    assert_eq!(ExportFormat::parse("xml"), None);
    assert_eq!(ExportFormat::parse(""), None);

    assert_eq!(ExportFormat::Pcapng.as_str(), "pcapng");
    assert_eq!(ExportFormat::Stream.as_str(), "stream");
    assert_eq!(ExportFormat::Json.as_str(), "json");
    assert_eq!(ExportFormat::Csv.as_str(), "csv");
    assert_eq!(ExportFormat::Findings.as_str(), "findings");
}

#[test]
fn capture_summary_and_findings_deterministic_across_loads() {
    let (_raws, c1) = export_fixture();
    let raws = vec![
        raw_frame(1, 1_700_000_000, 123_456_789, b"AAAAAA", 20),
        raw_frame(2, 1_700_000_001, 0, b"BBBBBBBB", 60),
        raw_frame(3, 1_700_000_002, 500, b"CCCC", 18),
    ];
    let c2 = Capture::from_bytes("mem", &write_pcapng(&raws)).unwrap();

    assert_eq!(
        serde_json::to_string(&c1.summary).unwrap(),
        serde_json::to_string(&c2.summary).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&c1.findings).unwrap(),
        serde_json::to_string(&c2.findings).unwrap()
    );
    // Re-serializing the same summary yields identical bytes (deterministic).
    assert_eq!(
        serde_json::to_string(&c1.summary).unwrap(),
        serde_json::to_string(&c1.summary).unwrap()
    );
    // The invariant gate passes on a freshly loaded capture from our own writer.
    let report = c1.invariants;
    assert!(report.ok, "invariants failed: {:?}", report.checks);
}

#[test]
fn export_json_is_byte_deterministic() {
    let (_raws, capture) = export_fixture();
    let fields: Vec<String> = ["frame.number", "frame.protocols", "frame.len", "info"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let p1 = temp_path("det1.json");
    let p2 = temp_path("det2.json");
    let _g1 = TempFile(p1.clone());
    let _g2 = TempFile(p2.clone());
    for p in [&p1, &p2] {
        export(
            &capture,
            &ExportRequest {
                format: ExportFormat::Json,
                path: p,
                selection: None,
                stream: None,
                fields: Some(&fields),
                mode: FollowMode::Ascii,
                limit: None,
            },
        )
        .unwrap();
    }
    assert_eq!(
        std::fs::read(&p1).unwrap(),
        std::fs::read(&p2).unwrap()
    );
}

#[test]
fn flow_table_is_used_by_summary_stream_count_via_registrations() {
    // Sanity: the summary's `streams` count follows FlowTable registrations.
    let mut flows = FlowTable::new();
    let a = Endpoint::v4([192, 0, 2, 1], 1000);
    let b = Endpoint::v4([192, 0, 2, 2], 2000);
    let s0 = summarize(&[], &flows, &[]).streams;
    assert_eq!(s0, 0);
    flows.register_tcp(1, 1.0, a, b, 1, TcpFlags::default(), &[], 60);
    flows.register_tcp(2, 2.0, a, b, 1, TcpFlags::default(), &[], 60);
    // Same flow twice -> still one stream.
    let s = summarize(&[], &flows, &[]);
    assert_eq!(s.streams, 1);
    assert_eq!(flows.flows().len(), 1);
    assert_eq!(flows.flows()[0].key.transport, Transport::Tcp);
}
