//! M17 tests: flow statistics, TCP analysis fields and new findings.
//!
//! Synthetic Ethernet/IPv4/TCP (and UDP) captures are built as raw frames and run
//! through `Capture::from_raw`, so they exercise the real dissector, flow table,
//! stream post-pass and `tcpstat::annotate` end to end.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::capture::Capture;
use sharkpipe_core::tcpstat::{endpoint_stats, flow_metrics, timeline};
use sharkpipe_core::types::{FieldValue, Packet, RawFrame};

const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];
const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const BASE_TS: i64 = 1_700_000_000;
const MS: i64 = 1_000_000;

const ALL_TCP_ANALYSIS_FIELDS: &[&str] = &[
    "tcp.analysis.retransmission",
    "tcp.analysis.fast_retransmission",
    "tcp.analysis.out_of_order",
    "tcp.analysis.duplicate_ack",
    "tcp.analysis.duplicate_ack_num",
    "tcp.analysis.zero_window",
    "tcp.analysis.window_full",
    "tcp.analysis.lost_segment",
    "tcp.analysis.keep_alive",
    "tcp.analysis.ack_rtt",
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn approx(a: f64, b: f64, tol: f64) {
    assert!((a - b).abs() <= tol, "expected {} ~= {} (tol {})", a, b, tol);
}

fn bool_field(p: &Packet, name: &str) -> Option<bool> {
    match &p.field(name)?.value {
        FieldValue::Bool(b) => Some(*b),
        _ => None,
    }
}

fn u64_field(p: &Packet, name: &str) -> Option<u64> {
    match &p.field(name)?.value {
        FieldValue::U64(v) => Some(*v),
        _ => None,
    }
}

fn f64_field(p: &Packet, name: &str) -> Option<f64> {
    match &p.field(name)?.value {
        FieldValue::Float(v) => Some(*v),
        _ => None,
    }
}

fn checksum_v4(src: [u8; 4], dst: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(segment.len() + 12);
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.push(0);
    buf.push(proto);
    buf.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    buf.extend_from_slice(segment);
    internet_checksum(&buf)
}

#[allow(clippy::too_many_arguments)]
fn tcp_v4(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut seg = Vec::new();
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack.to_be_bytes());
    seg.push(0x50);
    seg.push(flags);
    seg.extend_from_slice(&window.to_be_bytes());
    seg.extend_from_slice(&[0, 0]); // checksum placeholder
    seg.extend_from_slice(&[0, 0]); // urgent pointer
    seg.extend_from_slice(payload);
    let ck = checksum_v4(src, dst, 6, &seg);
    seg[16..18].copy_from_slice(&ck.to_be_bytes());
    seg
}

fn udp_v4(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut d = Vec::new();
    d.extend_from_slice(&sport.to_be_bytes());
    d.extend_from_slice(&dport.to_be_bytes());
    d.extend_from_slice(&len.to_be_bytes());
    d.extend_from_slice(&[0, 0]); // checksum placeholder
    d.extend_from_slice(payload);
    let ck = checksum_v4(src, dst, 17, &d);
    let ck = if ck == 0 { 0xffff } else { ck };
    d[6..8].copy_from_slice(&ck.to_be_bytes());
    d
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut v = vec![0u8; 20];
    v[0] = 0x45;
    v[2..4].copy_from_slice(&total_len.to_be_bytes());
    v[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    v[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    v[8] = 64;
    v[9] = proto;
    v[12..16].copy_from_slice(&src);
    v[16..20].copy_from_slice(&dst);
    let ck = internet_checksum(&v);
    v[10..12].copy_from_slice(&ck.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn eth(dst_mac: [u8; 6], src_mac: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(14 + payload.len());
    v.extend_from_slice(&dst_mac);
    v.extend_from_slice(&src_mac);
    v.extend_from_slice(&ethertype.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

struct TcpCapture {
    cport: u16,
    sport: u16,
    frames: Vec<RawFrame>,
}

impl TcpCapture {
    fn new() -> Self {
        TcpCapture {
            cport: 40000,
            sport: 80,
            frames: Vec::new(),
        }
    }

    fn frame(&mut self, data: Vec<u8>, offset_ns: i64) {
        let number = self.frames.len() as u32 + 1;
        let ts_sec = BASE_TS + offset_ns.div_euclid(1_000_000_000);
        let ts_nsec = offset_ns.rem_euclid(1_000_000_000) as u32;
        let len = data.len() as u32;
        self.frames.push(RawFrame {
            number,
            ts_sec,
            ts_nsec,
            captured_len: len,
            original_len: len,
            link_type: 1,
            interface_id: 0,
            data,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        from_server: bool,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        payload: &[u8],
        offset_ns: i64,
    ) {
        let data = if from_server {
            let seg = tcp_v4(
                SERVER_IP, CLIENT_IP, self.sport, self.cport, seq, ack, flags, window, payload,
            );
            eth(
                CLIENT_MAC,
                SERVER_MAC,
                0x0800,
                &ipv4(SERVER_IP, CLIENT_IP, 6, &seg),
            )
        } else {
            let seg = tcp_v4(
                CLIENT_IP, SERVER_IP, self.cport, self.sport, seq, ack, flags, window, payload,
            );
            eth(
                SERVER_MAC,
                CLIENT_MAC,
                0x0800,
                &ipv4(CLIENT_IP, SERVER_IP, 6, &seg),
            )
        };
        self.frame(data, offset_ns);
    }

    /// Client SYN at 0ms, server SYN-ACK at 10ms, client ACK at 20ms.
    fn handshake(&mut self) {
        self.push(false, 1000, 0, SYN, 64240, &[], 0);
        self.push(true, 5000, 1001, SYN | ACK, 64240, &[], 10 * MS);
        self.push(false, 1001, 5001, ACK, 64240, &[], 20 * MS);
    }

    fn push_udp(
        &mut self,
        from_server: bool,
        sport: u16,
        dport: u16,
        payload: &[u8],
        offset_ns: i64,
    ) {
        let data = if from_server {
            let seg = udp_v4(SERVER_IP, CLIENT_IP, sport, dport, payload);
            eth(
                CLIENT_MAC,
                SERVER_MAC,
                0x0800,
                &ipv4(SERVER_IP, CLIENT_IP, 17, &seg),
            )
        } else {
            let seg = udp_v4(CLIENT_IP, SERVER_IP, sport, dport, payload);
            eth(
                SERVER_MAC,
                CLIENT_MAC,
                0x0800,
                &ipv4(CLIENT_IP, SERVER_IP, 17, &seg),
            )
        };
        self.frame(data, offset_ns);
    }

    fn capture(self) -> Capture {
        let cap = Capture::from_raw("test".into(), self.frames);
        assert!(
            cap.invariants.ok,
            "invariants failed: {:#?}",
            cap.invariants
                .checks
                .iter()
                .filter(|c| !c.ok)
                .collect::<Vec<_>>()
        );
        cap
    }
}

fn assert_no_analysis_fields(p: &Packet) {
    for name in ALL_TCP_ANALYSIS_FIELDS {
        assert!(
            p.field(name).is_none(),
            "unexpected {} on frame {}",
            name,
            p.meta.number
        );
    }
}

// ---------------------------------------------------------------------------
// Frame timing fields
// ---------------------------------------------------------------------------

#[test]
fn frame_time_relative_and_delta_fields() {
    let mut c = TcpCapture::new();
    c.push(false, 1000, 0, SYN, 64240, &[], 0);
    c.push(true, 5000, 1001, SYN | ACK, 64240, &[], 500 * MS);
    c.push(false, 1001, 5001, ACK, 64240, &[], 750 * MS);
    let cap = c.capture();

    let rel = [0.0, 0.5, 0.75];
    let deltas = [0.0, 0.5, 0.25];
    for (i, p) in cap.frames.iter().enumerate() {
        let r = f64_field(p, "frame.time_relative").expect("frame.time_relative f64");
        approx(r, rel[i], 1e-6);
        let d = f64_field(p, "frame.time_delta").expect("frame.time_delta f64");
        approx(d, deltas[i], 1e-6);
    }
    assert_eq!(f64_field(&cap.frames[0], "frame.time_relative"), Some(0.0));
    assert_eq!(f64_field(&cap.frames[0], "frame.time_delta"), Some(0.0));
    assert_eq!(
        cap.frames[0].display("frame.time_relative"),
        Some("0.000000000")
    );
    assert_eq!(
        cap.frames[2].display("frame.time_delta"),
        Some("0.250000000")
    );

    // Filters evaluate the new fields.
    assert_eq!(cap.filter("frame.time_relative >= 0.5").unwrap(), vec![2, 3]);
    assert_eq!(cap.filter("frame.time_delta > 0.4").unwrap(), vec![2]);
}

// ---------------------------------------------------------------------------
// TCP analysis fields
// ---------------------------------------------------------------------------

#[test]
fn retransmission_detected_on_same_seq() {
    let mut c = TcpCapture::new();
    c.handshake();
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", 100 * MS);
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", 150 * MS);
    let cap = c.capture();

    for i in 0..3 {
        assert_no_analysis_fields(&cap.frames[i]);
    }
    assert!(bool_field(&cap.frames[3], "tcp.analysis.retransmission").is_none());
    assert_eq!(
        bool_field(&cap.frames[4], "tcp.analysis.retransmission"),
        Some(true)
    );
    assert!(bool_field(&cap.frames[4], "tcp.analysis.out_of_order").is_none());
    assert!(bool_field(&cap.frames[4], "tcp.analysis.lost_segment").is_none());
    assert!(bool_field(&cap.frames[4], "tcp.analysis.fast_retransmission").is_none());

    let f = cap
        .findings
        .iter()
        .find(|f| f.category == "tcp_retransmission")
        .expect("tcp_retransmission finding");
    assert_eq!(f.severity, "low");
    assert_eq!(f.frames, vec![5]);
}

#[test]
fn fast_retransmission_after_three_dup_acks() {
    let mut c = TcpCapture::new();
    c.handshake();
    let t = 100 * MS;
    // frame 4: client data [1001, 1011)
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"AAAAAAAAAA", t);
    // frame 5: server's normal ACK (acks 1011)
    c.push(true, 5001, 1011, ACK, 64240, &[], t + 10 * MS);
    // frame 6: client data [1011, 1021) (lost on the wire)
    c.push(false, 1011, 5001, PSH | ACK, 64240, b"BBBBBBBBBB", t + 20 * MS);
    // frame 7: client data [1031, 1041) arrives with a gap before it
    c.push(false, 1031, 5001, PSH | ACK, 64240, b"DDDDDDDDDD", t + 30 * MS);
    // frames 8, 9, 10: three duplicate ACKs for 1011
    c.push(true, 5001, 1011, ACK, 64240, &[], t + 40 * MS);
    c.push(true, 5001, 1011, ACK, 64240, &[], t + 50 * MS);
    c.push(true, 5001, 1011, ACK, 64240, &[], t + 60 * MS);
    // frame 11: client retransmits [1011, 1021)
    c.push(false, 1011, 5001, PSH | ACK, 64240, b"BBBBBBBBBB", t + 70 * MS);
    let cap = c.capture();

    // frame 4: normal data, acked by frame 5 -> ack_rtt 0.010
    assert!(bool_field(&cap.frames[3], "tcp.analysis.retransmission").is_none());
    approx(
        f64_field(&cap.frames[3], "tcp.analysis.ack_rtt").expect("ack_rtt on frame 4"),
        0.010,
        1e-5,
    );

    // frame 5: first pure ACK -> not a duplicate
    assert!(bool_field(&cap.frames[4], "tcp.analysis.duplicate_ack").is_none());

    // frame 6: contiguous data -> nothing
    assert!(bool_field(&cap.frames[5], "tcp.analysis.retransmission").is_none());
    assert!(bool_field(&cap.frames[5], "tcp.analysis.lost_segment").is_none());
    assert!(bool_field(&cap.frames[5], "tcp.analysis.out_of_order").is_none());

    // frame 7: gap before it -> lost_segment, not retrans/out-of-order
    assert_eq!(bool_field(&cap.frames[6], "tcp.analysis.lost_segment"), Some(true));
    assert!(bool_field(&cap.frames[6], "tcp.analysis.retransmission").is_none());
    assert!(bool_field(&cap.frames[6], "tcp.analysis.out_of_order").is_none());

    // frames 8..10: duplicate ACKs of 1011
    for idx in 7..10 {
        assert_eq!(
            bool_field(&cap.frames[idx], "tcp.analysis.duplicate_ack"),
            Some(true),
            "frame {} should be a dup ack",
            idx + 1
        );
        assert_eq!(
            u64_field(&cap.frames[idx], "tcp.analysis.duplicate_ack_num"),
            Some(1011)
        );
    }

    // frame 11: retransmission + fast retransmission
    assert_eq!(
        bool_field(&cap.frames[10], "tcp.analysis.retransmission"),
        Some(true)
    );
    assert_eq!(
        bool_field(&cap.frames[10], "tcp.analysis.fast_retransmission"),
        Some(true)
    );
    assert!(bool_field(&cap.frames[10], "tcp.analysis.out_of_order").is_none());
    assert!(bool_field(&cap.frames[10], "tcp.analysis.lost_segment").is_none());

    // finding aggregates the dup ack frames
    let f = cap
        .findings
        .iter()
        .find(|f| f.category == "tcp_dup_ack")
        .expect("tcp_dup_ack finding");
    assert_eq!(f.severity, "low");
    assert_eq!(f.frames, vec![8, 9, 10]);
}

#[test]
fn lost_segment_and_out_of_order() {
    let mut c = TcpCapture::new();
    c.handshake();
    let t = 100 * MS;
    // frame 4: [1001, 1011)
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", t);
    // frame 5: [1031, 1036) -> 20-byte gap before it
    c.push(false, 1031, 5001, PSH | ACK, 64240, b"later", t + 10 * MS);
    // frame 6: [1021, 1031) fills the hole, arrives after later data
    c.push(false, 1021, 5001, PSH | ACK, 64240, b"0123456789", t + 20 * MS);
    let cap = c.capture();

    assert!(bool_field(&cap.frames[3], "tcp.analysis.lost_segment").is_none());
    assert!(bool_field(&cap.frames[3], "tcp.analysis.out_of_order").is_none());

    assert_eq!(bool_field(&cap.frames[4], "tcp.analysis.lost_segment"), Some(true));
    assert!(bool_field(&cap.frames[4], "tcp.analysis.out_of_order").is_none());
    assert!(bool_field(&cap.frames[4], "tcp.analysis.retransmission").is_none());

    assert_eq!(bool_field(&cap.frames[5], "tcp.analysis.out_of_order"), Some(true));
    assert!(bool_field(&cap.frames[5], "tcp.analysis.lost_segment").is_none());
    assert!(bool_field(&cap.frames[5], "tcp.analysis.retransmission").is_none());

    let f = cap
        .findings
        .iter()
        .find(|f| f.category == "tcp_out_of_order")
        .expect("tcp_out_of_order finding");
    assert_eq!(f.severity, "low");
    assert_eq!(f.frames, vec![6]);
}

#[test]
fn duplicate_acks_with_same_ack_and_window() {
    let mut c = TcpCapture::new();
    c.handshake();
    let t = 100 * MS;
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", t); // frame 4
    c.push(true, 5001, 1011, ACK, 64240, &[], t + 10 * MS); // frame 5: first pure ACK
    c.push(true, 5001, 1011, ACK, 64240, &[], t + 20 * MS); // frame 6: dup
    c.push(true, 5001, 1011, ACK, 64240, &[], t + 30 * MS); // frame 7: dup
    c.push(false, 1011, 5001, PSH | ACK, 64240, b"more!", t + 40 * MS); // frame 8
    c.push(true, 5001, 1016, ACK, 64240, &[], t + 50 * MS); // frame 9: new ack
    let cap = c.capture();

    assert!(bool_field(&cap.frames[4], "tcp.analysis.duplicate_ack").is_none());
    assert!(bool_field(&cap.frames[4], "tcp.analysis.duplicate_ack_num").is_none());
    for idx in [5usize, 6] {
        assert_eq!(
            bool_field(&cap.frames[idx], "tcp.analysis.duplicate_ack"),
            Some(true)
        );
        assert_eq!(
            u64_field(&cap.frames[idx], "tcp.analysis.duplicate_ack_num"),
            Some(1011)
        );
    }
    assert!(bool_field(&cap.frames[8], "tcp.analysis.duplicate_ack").is_none());
    assert!(bool_field(&cap.frames[8], "tcp.analysis.duplicate_ack_num").is_none());

    // Frame 4 acked by frame 5, frame 8 acked by frame 9.
    approx(f64_field(&cap.frames[3], "tcp.analysis.ack_rtt").unwrap(), 0.010, 1e-5);
    approx(f64_field(&cap.frames[7], "tcp.analysis.ack_rtt").unwrap(), 0.010, 1e-5);

    let f = cap
        .findings
        .iter()
        .find(|f| f.category == "tcp_dup_ack")
        .expect("tcp_dup_ack finding");
    assert_eq!(f.frames, vec![6, 7]);
}

#[test]
fn zero_window_and_window_update() {
    let mut c = TcpCapture::new();
    c.handshake();
    let t = 100 * MS;
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", t); // frame 4
    c.push(true, 5001, 1011, ACK, 0, &[], t + 10 * MS); // frame 5: zero window
    c.push(true, 5001, 1011, ACK, 2048, &[], t + 20 * MS); // frame 6: window update
    let cap = c.capture();

    assert_eq!(bool_field(&cap.frames[4], "tcp.analysis.zero_window"), Some(true));
    assert!(bool_field(&cap.frames[5], "tcp.analysis.zero_window").is_none());
    // A window update with the same ack is not a duplicate ACK.
    assert!(bool_field(&cap.frames[5], "tcp.analysis.duplicate_ack").is_none());
    assert!(bool_field(&cap.frames[3], "tcp.analysis.zero_window").is_none());

    let f = cap
        .findings
        .iter()
        .find(|f| f.category == "tcp_zero_window")
        .expect("tcp_zero_window finding");
    assert_eq!(f.severity, "medium");
    assert_eq!(f.frames, vec![5]);
}

#[test]
fn window_full_approximation() {
    let mut c = TcpCapture::new();
    c.handshake();
    let t = 100 * MS;
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", t); // frame 4: [1001,1011)
    // frame 5: server advertises window [1011, 1111)
    c.push(true, 5001, 1011, ACK, 100, &[], t + 10 * MS);
    // frame 6: client fills the window exactly (end 1111 == 1011 + 100)
    c.push(false, 1011, 5001, PSH | ACK, 64240, &[b'x'; 100], t + 20 * MS);
    // frame 7: goes beyond the advertised window -> not flagged
    c.push(false, 1111, 5001, PSH | ACK, 64240, &[b'y'; 10], t + 30 * MS);
    let cap = c.capture();

    assert!(bool_field(&cap.frames[3], "tcp.analysis.window_full").is_none());
    assert_eq!(bool_field(&cap.frames[5], "tcp.analysis.window_full"), Some(true));
    assert!(bool_field(&cap.frames[6], "tcp.analysis.window_full").is_none());
}

#[test]
fn keep_alive_probe_and_ack() {
    let mut c = TcpCapture::new();
    c.handshake();
    let t = 100 * MS;
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", t); // frame 4: next seq 1011
    c.push(true, 5001, 1011, ACK, 64240, &[], t + 10 * MS); // frame 5: server ACK, next seq 5001
    // frame 6: client probe at next_seq - 1 = 1010, len 0
    c.push(false, 1010, 5001, ACK, 64240, &[], t + 5_000 * MS);
    // frame 7: server keep-alive ACK at its next_seq - 1 = 5000, ack unchanged
    c.push(true, 5000, 1011, ACK, 64240, &[], t + 5_010 * MS);
    let cap = c.capture();

    assert!(bool_field(&cap.frames[4], "tcp.analysis.keep_alive").is_none());
    for idx in [5usize, 6] {
        assert_eq!(
            bool_field(&cap.frames[idx], "tcp.analysis.keep_alive"),
            Some(true),
            "frame {} should be keep-alive",
            idx + 1
        );
        assert!(bool_field(&cap.frames[idx], "tcp.analysis.retransmission").is_none());
        assert!(bool_field(&cap.frames[idx], "tcp.analysis.out_of_order").is_none());
        assert!(bool_field(&cap.frames[idx], "tcp.analysis.lost_segment").is_none());
        assert!(bool_field(&cap.frames[idx], "tcp.analysis.duplicate_ack").is_none());
    }
}

#[test]
fn ack_rtt_and_flow_metrics() {
    let mut c = TcpCapture::new();
    c.push(false, 1000, 0, SYN, 64240, &[], 0);
    c.push(true, 5000, 1001, SYN | ACK, 64240, &[], 10 * MS);
    c.push(false, 1001, 5001, ACK, 64240, &[], 20 * MS);
    let t = 100 * MS;
    // frame 4: [1001, 1011) at 100ms, acked at 250ms -> rtt 0.150
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"AAAAAAAAAA", t);
    c.push(true, 5001, 1011, ACK, 64240, &[], 250 * MS);
    // frame 6: [1011, 1016) at 300ms; partial ack at 350ms (dup), full ack at 400ms
    c.push(false, 1011, 5001, PSH | ACK, 64240, b"BBBBB", 300 * MS);
    c.push(true, 5001, 1011, ACK, 64240, &[], 350 * MS);
    c.push(true, 5001, 1016, ACK, 64240, &[], 400 * MS);
    let cap = c.capture();

    // frame indices: frame 4 -> idx 3 has rtt 0.150; frame 6 -> idx 5 has 0.100
    approx(
        f64_field(&cap.frames[3], "tcp.analysis.ack_rtt").expect("rtt on frame 4"),
        0.150,
        1e-5,
    );
    approx(
        f64_field(&cap.frames[5], "tcp.analysis.ack_rtt").expect("rtt on frame 6"),
        0.100,
        1e-5,
    );
    for idx in [4usize, 6, 7] {
        assert!(
            f64_field(&cap.frames[idx], "tcp.analysis.ack_rtt").is_none(),
            "unexpected ack_rtt on frame {}",
            idx + 1
        );
    }
    // frame 7 is a duplicate ACK (same ack and window as frame 5)
    assert_eq!(bool_field(&cap.frames[6], "tcp.analysis.duplicate_ack"), Some(true));

    let all_ids = cap.filter("tcp.analysis.ack_rtt > 0.12").unwrap();
    assert_eq!(all_ids, vec![4]);

    let metrics = flow_metrics(&cap.frames, &cap.flows);
    assert_eq!(metrics.len(), 1);
    let m = &metrics[0];
    assert_eq!(m.stream, 0);
    assert_eq!(m.proto, "tcp");
    assert_eq!(m.client, "10.0.0.1:40000");
    assert_eq!(m.server, "10.0.0.2:80");
    assert_eq!(m.packets, 8);
    let total: u64 = cap.frames.iter().map(|p| p.meta.captured_len as u64).sum();
    assert_eq!(m.bytes, total);
    approx(m.duration, 0.400, 1e-5);
    assert_eq!(m.bytes_c2s, 54 + 54 + 64 + 59);
    assert_eq!(m.bytes_s2c, 54 + 54 + 54 + 54);
    assert_eq!(m.retransmissions, 0);
    assert_eq!(m.dup_acks, 1);
    assert_eq!(m.zero_windows, 0);
    approx(m.rtt_syn.expect("rtt_syn"), 0.010, 1e-5);
    approx(m.rtt_avg.expect("rtt_avg"), 0.125, 1e-5);
}

#[test]
fn sequence_wraparound() {
    let mut c = TcpCapture::new();
    let isn: u32 = 0xFFFF_FFF0;
    c.push(false, isn, 0, SYN, 64240, &[], 0);
    c.push(true, 5000, isn.wrapping_add(1), SYN | ACK, 64240, &[], 10 * MS);
    c.push(false, isn.wrapping_add(1), 5001, ACK, 64240, &[], 20 * MS);
    let t = 100 * MS;
    // frame 4: [0xFFFFFFF1, 0x00000005) crosses the wrap
    let seg = [b'a'; 20];
    c.push(false, isn.wrapping_add(1), 5001, PSH | ACK, 64240, &seg, t);
    // frame 5: ACK for the wrapped end 0x00000005 -> ack_rtt on frame 4
    c.push(
        true,
        5001,
        isn.wrapping_add(1).wrapping_add(20),
        ACK,
        64240,
        &[],
        t + 50 * MS,
    );
    // frame 6: contiguous after the wrap
    c.push(false, 5, 5001, PSH | ACK, 64240, b"hello", t + 100 * MS);
    // frame 7: retransmission of the wrapped range
    c.push(false, isn.wrapping_add(1), 5001, PSH | ACK, 64240, &seg, t + 150 * MS);
    let cap = c.capture();

    assert!(bool_field(&cap.frames[3], "tcp.analysis.retransmission").is_none());
    assert!(bool_field(&cap.frames[3], "tcp.analysis.out_of_order").is_none());
    assert!(bool_field(&cap.frames[3], "tcp.analysis.lost_segment").is_none());
    approx(
        f64_field(&cap.frames[3], "tcp.analysis.ack_rtt").expect("rtt across wrap"),
        0.050,
        1e-5,
    );
    // frame 6 is contiguous across the wrap: none of the sequence anomalies
    assert!(bool_field(&cap.frames[5], "tcp.analysis.retransmission").is_none());
    assert!(bool_field(&cap.frames[5], "tcp.analysis.out_of_order").is_none());
    assert!(bool_field(&cap.frames[5], "tcp.analysis.lost_segment").is_none());
    // frame 7 is a retransmission, not out-of-order / lost
    assert_eq!(bool_field(&cap.frames[6], "tcp.analysis.retransmission"), Some(true));
    assert!(bool_field(&cap.frames[6], "tcp.analysis.out_of_order").is_none());
    assert!(bool_field(&cap.frames[6], "tcp.analysis.lost_segment").is_none());
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

#[test]
fn new_findings_categories_and_order() {
    let mut c = TcpCapture::new();
    c.handshake();
    let t = 100 * MS;
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", t); // frame 4
    c.push(true, 5001, 1011, ACK, 0, &[], t + 10 * MS); // frame 5: zero window
    c.push(true, 5001, 1011, ACK, 0, &[], t + 20 * MS); // frame 6: dup ack + zero window
    c.push(false, 1031, 5001, PSH | ACK, 64240, b"gap!", t + 30 * MS); // frame 7: lost
    c.push(false, 1021, 5001, PSH | ACK, 64240, b"mid!", t + 40 * MS); // frame 8: out of order
    let cap = c.capture();

    let cats: Vec<&str> = cap.findings.iter().map(|f| f.category.as_str()).collect();
    assert_eq!(
        cats,
        vec!["tcp_zero_window", "tcp_dup_ack", "tcp_out_of_order"]
    );
    let get = |cat: &str| {
        cap.findings
            .iter()
            .find(|f| f.category == cat)
            .unwrap_or_else(|| panic!("missing finding {}", cat))
    };
    assert_eq!(get("tcp_zero_window").severity, "medium");
    assert_eq!(get("tcp_zero_window").frames, vec![5, 6]);
    assert_eq!(get("tcp_dup_ack").severity, "low");
    assert_eq!(get("tcp_dup_ack").frames, vec![6]);
    assert_eq!(get("tcp_out_of_order").severity, "low");
    assert_eq!(get("tcp_out_of_order").frames, vec![8]);
    for f in &cap.findings {
        assert!(!f.title.is_empty());
        assert!(!f.detail.is_empty());
    }
}

// ---------------------------------------------------------------------------
// flow_metrics / endpoint_stats / timeline
// ---------------------------------------------------------------------------

#[test]
fn flow_metrics_endpoint_stats_and_timeline() {
    let mut c = TcpCapture::new();
    c.handshake(); // 0ms, 10ms, 20ms
    let t = 100 * MS;
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", t); // frame 4
    c.push(true, 5001, 1011, ACK, 0, &[], 150 * MS); // frame 5: ack + zero window
    c.push_udp(false, 40000, 53, b"query", 500 * MS); // frame 6
    c.push_udp(true, 53, 40000, b"answer", 520 * MS); // frame 7
    let cap = c.capture();

    // --- flow_metrics ---
    let metrics = flow_metrics(&cap.frames, &cap.flows);
    assert_eq!(metrics.len(), 2);
    // Sorted by stream index (both 0), then proto ("tcp" < "udp").
    assert_eq!(metrics[0].proto, "tcp");
    assert_eq!(metrics[1].proto, "udp");

    let tcp = &metrics[0];
    assert_eq!(tcp.stream, 0);
    assert_eq!(tcp.client, "10.0.0.1:40000");
    assert_eq!(tcp.server, "10.0.0.2:80");
    assert_eq!(tcp.packets, 5);
    assert_eq!(tcp.bytes, 54 + 54 + 54 + 64 + 54);
    approx(tcp.duration, 0.150, 1e-5);
    assert_eq!(tcp.bytes_c2s, 54 + 54 + 64);
    assert_eq!(tcp.bytes_s2c, 54 + 54);
    assert_eq!(tcp.retransmissions, 0);
    assert_eq!(tcp.dup_acks, 0);
    assert_eq!(tcp.zero_windows, 1);
    approx(tcp.rtt_syn.expect("tcp rtt_syn"), 0.010, 1e-5);
    approx(tcp.rtt_avg.expect("tcp rtt_avg"), 0.050, 1e-5);

    let udp = &metrics[1];
    assert_eq!(udp.stream, 0);
    assert_eq!(udp.packets, 2);
    assert_eq!(udp.bytes, 47 + 48);
    assert_eq!(udp.bytes_c2s, 47);
    assert_eq!(udp.bytes_s2c, 48);
    assert_eq!(udp.retransmissions, 0);
    assert_eq!(udp.dup_acks, 0);
    assert_eq!(udp.zero_windows, 0);
    assert!(udp.rtt_syn.is_none());
    assert!(udp.rtt_avg.is_none());

    // --- endpoint_stats ---
    let eps = endpoint_stats(&cap.frames);
    assert_eq!(eps.len(), 4);
    // Sorted by bytes desc, then addr.
    let total: Vec<u64> = eps.iter().map(|e| e.bytes).collect();
    assert_eq!(total, vec![280, 280, 95, 95]);
    // TCP client endpoint 10.0.0.1:40000: sent 172, received 108.
    assert_eq!(eps[0].addr, "10.0.0.1");
    assert_eq!(eps[0].port, 40000);
    assert_eq!(eps[0].packets, 5);
    assert_eq!(eps[0].bytes, 280);
    assert_eq!(eps[0].tx_bytes, 172);
    assert_eq!(eps[0].rx_bytes, 108);
    assert_eq!(eps[1].addr, "10.0.0.2");
    assert_eq!(eps[1].port, 80);
    assert_eq!(eps[1].packets, 5);
    assert_eq!(eps[1].tx_bytes, 108);
    assert_eq!(eps[1].rx_bytes, 172);
    // Tie on 95 bytes: sorted by addr then port ("10.0.0.1" < "10.0.0.2").
    assert_eq!(eps[2].addr, "10.0.0.1");
    assert_eq!(eps[2].port, 40000);
    assert_eq!(eps[2].packets, 2);
    assert_eq!(eps[2].tx_bytes, 47);
    assert_eq!(eps[2].rx_bytes, 48);
    assert_eq!(eps[3].addr, "10.0.0.2");
    assert_eq!(eps[3].port, 53);
    assert_eq!(eps[3].packets, 2);
    assert_eq!(eps[3].tx_bytes, 48);
    assert_eq!(eps[3].rx_bytes, 47);
    for e in &eps {
        assert_eq!(e.bytes, e.tx_bytes + e.rx_bytes);
    }

    // --- timeline ---
    let tl = timeline(&cap.frames, 0.25);
    assert_eq!(tl.len(), 3);
    approx(tl[0].start_sec, BASE_TS as f64, 1e-6);
    approx(tl[1].start_sec, BASE_TS as f64 + 0.25, 1e-6);
    approx(tl[2].start_sec, BASE_TS as f64 + 0.50, 1e-6);
    assert_eq!(tl[0].frames, 5);
    assert_eq!(tl[1].frames, 0);
    assert_eq!(tl[2].frames, 2);
    let sum = |ps: &[Packet]| ps.iter().map(|p| p.meta.captured_len as u64).sum::<u64>();
    assert_eq!(tl[0].bytes, sum(&cap.frames[..5]));
    assert_eq!(tl[1].bytes, 0);
    assert_eq!(tl[2].bytes, sum(&cap.frames[5..]));
    assert_eq!(tl.iter().map(|b| b.frames).sum::<u64>(), 7);

    // Invalid bucket widths return an empty timeline.
    assert!(timeline(&cap.frames, 0.0).is_empty());
    assert!(timeline(&cap.frames, -1.0).is_empty());
    assert!(timeline(&cap.frames, f64::NAN).is_empty());
    assert!(timeline(&cap.frames, f64::INFINITY).is_empty());

    // Determinism: repeated calls serialize identically.
    assert_eq!(
        serde_json::to_string(&flow_metrics(&cap.frames, &cap.flows)).unwrap(),
        serde_json::to_string(&metrics).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&endpoint_stats(&cap.frames)).unwrap(),
        serde_json::to_string(&eps).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&timeline(&cap.frames, 0.25)).unwrap(),
        serde_json::to_string(&tl).unwrap()
    );
}

// ---------------------------------------------------------------------------
// Edge cases & determinism
// ---------------------------------------------------------------------------

#[test]
fn empty_and_syn_only_captures() {
    let empty = Capture::from_raw("empty".into(), vec![]);
    assert!(empty.frames.is_empty());
    assert!(empty.invariants.ok);
    assert!(flow_metrics(&empty.frames, &empty.flows).is_empty());
    assert!(endpoint_stats(&empty.frames).is_empty());
    assert!(timeline(&empty.frames, 1.0).is_empty());
    assert!(empty.findings.is_empty());

    // SYN-only flow: no analysis fields, no findings, no RTT.
    let mut c = TcpCapture::new();
    c.push(false, 1000, 0, SYN, 64240, &[], 0);
    let cap = c.capture();
    assert_no_analysis_fields(&cap.frames[0]);
    let m = flow_metrics(&cap.frames, &cap.flows);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].packets, 1);
    assert_eq!(m[0].retransmissions, 0);
    assert_eq!(m[0].dup_acks, 0);
    assert_eq!(m[0].zero_windows, 0);
    assert!(m[0].rtt_syn.is_none());
    assert!(m[0].rtt_avg.is_none());
    assert!(cap.findings.is_empty(), "unexpected findings: {:?}", cap.findings);

    // Empty-ish TCP capture with only a FIN/RST control segment does not panic.
    let mut c = TcpCapture::new();
    c.push(false, 1000, 0, FIN | ACK, 64240, &[], 0);
    let cap = c.capture();
    let p = &cap.frames[0];
    assert!(bool_field(p, "tcp.analysis.retransmission").is_none());
    assert!(bool_field(p, "tcp.analysis.lost_segment").is_none());
    let _ = endpoint_stats(&cap.frames);
    let _ = timeline(&cap.frames, 1.0);
}

#[test]
fn analysis_outputs_are_deterministic_across_runs() {
    fn build() -> Capture {
        let mut c = TcpCapture::new();
        c.handshake();
        let t = 100 * MS;
        c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", t); // frame 4
        c.push(true, 5001, 1011, ACK, 64240, &[], t + 10 * MS); // frame 5
        c.push(true, 5001, 1011, ACK, 64240, &[], t + 20 * MS); // frame 6 dup ack
        c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", t + 30 * MS); // frame 7 retrans
        c.push(false, 1031, 5001, PSH | ACK, 64240, b"gap!", t + 40 * MS); // frame 8 lost
        c.push(false, 1021, 5001, PSH | ACK, 64240, b"mid!", t + 50 * MS); // frame 9 ooo
        c.push(true, 5001, 1035, ACK, 0, &[], t + 60 * MS); // frame 10 zero window
        c.capture()
    }
    let a = build();
    let b = build();
    assert_eq!(
        serde_json::to_string(&a.frames).unwrap(),
        serde_json::to_string(&b.frames).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&a.findings).unwrap(),
        serde_json::to_string(&b.findings).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&flow_metrics(&a.frames, &a.flows)).unwrap(),
        serde_json::to_string(&flow_metrics(&b.frames, &b.flows)).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&endpoint_stats(&a.frames)).unwrap(),
        serde_json::to_string(&endpoint_stats(&b.frames)).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&timeline(&a.frames, 0.05)).unwrap(),
        serde_json::to_string(&timeline(&b.frames, 0.05)).unwrap()
    );
    // Re-running annotate in place is idempotent (no duplicated fields).
    let mut frames = a.frames.clone();
    let before = serde_json::to_string(&frames).unwrap();
    sharkpipe_core::tcpstat::annotate(&mut frames, &a.flows);
    assert_eq!(before, serde_json::to_string(&frames).unwrap());
}

#[test]
fn filters_match_analysis_fields() {
    let mut c = TcpCapture::new();
    c.handshake(); // frames 1..3
    let t = 100 * MS;
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", t); // frame 4
    c.push(true, 5001, 1011, ACK, 64240, &[], 150 * MS); // frame 5 (rtt 0.050)
    c.push(true, 5001, 1011, ACK, 64240, &[], 200 * MS); // frame 6 dup ack
    c.push(false, 1001, 5001, PSH | ACK, 64240, b"0123456789", 250 * MS); // frame 7 retrans
    let cap = c.capture();

    assert_eq!(cap.filter("tcp.analysis.retransmission").unwrap(), vec![7]);
    assert_eq!(
        cap.filter("tcp.analysis.duplicate_ack == true").unwrap(),
        vec![6]
    );
    assert_eq!(
        cap.filter("tcp.analysis.duplicate_ack_num == 1011").unwrap(),
        vec![6]
    );
    assert_eq!(cap.filter("tcp.analysis.ack_rtt >= 0.04").unwrap(), vec![4]);
    assert_eq!(cap.filter("tcp.analysis.ack_rtt < 0.04").unwrap(), Vec::<u32>::new());
    assert_eq!(cap.filter("frame.time_relative > 0.05").unwrap(), vec![4, 5, 6, 7]);
    assert_eq!(cap.filter("frame.time_delta > 0.06").unwrap(), vec![4]);
}
