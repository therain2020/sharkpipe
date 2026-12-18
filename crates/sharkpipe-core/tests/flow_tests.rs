use sharkpipe_core::bytes::hex_spaced;
use sharkpipe_core::flow::{
    DirBuffer, Direction, Endpoint, FlowKey, FlowTable, FollowMode, IpAddrKey, TcpFlags, Transport,
};

fn approx(a: f64, b: f64) {
    assert!((a - b).abs() < 1e-9, "expected {} ~= {}", a, b);
}

fn syn() -> TcpFlags {
    TcpFlags {
        syn: true,
        ..Default::default()
    }
}

fn syn_ack() -> TcpFlags {
    TcpFlags {
        syn: true,
        ack: true,
        ..Default::default()
    }
}

fn ack() -> TcpFlags {
    TcpFlags {
        ack: true,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// FlowKey canonicalization
// ---------------------------------------------------------------------------

#[test]
fn flow_key_canonicalization_v4() {
    let low = Endpoint::v4([10, 0, 0, 1], 80);
    let high = Endpoint::v4([10, 0, 0, 2], 50000);

    let (k1, d1) = FlowKey::new(Transport::Tcp, low, high);
    let (k2, d2) = FlowKey::new(Transport::Tcp, high, low);

    assert_eq!(k1, k2, "both directions map to the same canonical key");
    assert_eq!(d1, Direction::A2B);
    assert_eq!(d2, Direction::B2A);
    assert_eq!(k1.a, low);
    assert_eq!(k1.b, high);
    assert_eq!(k1.transport, Transport::Tcp);

    // Transport participates in the key.
    let (k3, _) = FlowKey::new(Transport::Udp, low, high);
    assert_ne!(k1, k3);
}

#[test]
fn flow_key_canonicalization_port_tiebreak_and_v6() {
    // Same IP, different ports -> ordered by port.
    let e1 = Endpoint::v4([10, 0, 0, 1], 22);
    let e2 = Endpoint::v4([10, 0, 0, 1], 23);
    let (k, d) = FlowKey::new(Transport::Tcp, e2, e1);
    assert_eq!(k.a, e1);
    assert_eq!(k.b, e2);
    assert_eq!(d, Direction::B2A);

    // IPv6 endpoints canonicalize and display with brackets.
    let v6a = Endpoint::v6([
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ], 80);
    let v6b = Endpoint::v6([
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    ], 50000);
    let (k6, d6) = FlowKey::new(Transport::Udp, v6b, v6a);
    assert_eq!(k6.a, v6a);
    assert_eq!(k6.b, v6b);
    assert_eq!(d6, Direction::B2A);
    assert!(matches!(k6.a.ip, IpAddrKey::V6(_)));
    assert_eq!(v6a.to_string(), "[2001:db8:0:0:0:0:0:1]:80");
    assert_eq!(Endpoint::v4([1, 2, 3, 4], 53).to_string(), "1.2.3.4:53");
}

// ---------------------------------------------------------------------------
// TCP client heuristic / stream indices / counters
// ---------------------------------------------------------------------------

#[test]
fn tcp_client_heuristic_syn_sender_is_client() {
    let client = Endpoint::v4([10, 0, 0,2], 50000);
    let server = Endpoint::v4([10, 0, 0, 1], 80); // lower endpoint => key.a
    let mut t = FlowTable::new();

    // Client (higher endpoint) sends SYN => direction B2A.
    let o1 = t.register_tcp(1, 1.0, client, server, 1000, syn(), &[], 60);
    assert_eq!(o1.stream, 0);
    assert_eq!(o1.direction, Direction::B2A);
    assert!(!o1.retransmission && !o1.out_of_order);

    // Server answers with SYN-ACK => direction A2B.
    let o2 = t.register_tcp(2, 1.1, server, client, 5000, syn_ack(), &[], 60);
    assert_eq!(o2.stream, 0);
    assert_eq!(o2.direction, Direction::A2B);

    let f = t.find(Transport::Tcp, 0).unwrap();
    assert_eq!(f.client, client);
    assert_eq!(f.server(), server);
    assert_eq!(f.key.a, server);
    assert_eq!(f.key.b, client);
    let tcp = f.tcp.as_ref().unwrap();
    assert!(tcp.syn_seen);
    assert!(tcp.syn_ack_seen);
    assert_eq!(f.packet_count(), 2);
    assert_eq!(f.byte_count(), 120);
    assert_eq!(f.frames, vec![1, 2]);
    approx(f.duration_s(), 0.1);
}

#[test]
fn tcp_client_heuristic_syn_ack_first_receiver_is_client() {
    let client = Endpoint::v4([10, 0, 0, 2], 50001);
    let server = Endpoint::v4([10, 0, 0, 1], 443);
    let mut t = FlowTable::new();

    // Only the SYN-ACK is captured: server -> client, so the receiver is the client.
    let o = t.register_tcp(1, 5.0, server, client, 5000, syn_ack(), &[], 60);
    assert_eq!(o.stream, 0);
    let f = t.find(Transport::Tcp, 0).unwrap();
    assert_eq!(f.client, client);
    assert_eq!(f.server(), server);

    // Client -> server data must land in the client->server buffer.
    t.register_tcp(2, 5.1, client, server, 1001, ack(), b"ping", 64);
    t.register_tcp(3, 5.2, server, client, 5001, ack(), b"pong", 64);

    let f = t.find(Transport::Tcp, 0).unwrap();
    let (c2s, s2c) = f.ordered_tcp_buffers().unwrap();
    assert_eq!(c2s.reassemble().0, b"ping");
    assert_eq!(s2c.reassemble().0, b"pong");
}

#[test]
fn tcp_client_heuristic_late_syn_after_data() {
    let client = Endpoint::v4([10, 0, 0, 2], 50002);
    let server = Endpoint::v4([10, 0, 0, 1], 80);
    let mut t = FlowTable::new();

    // Capture starts mid-stream with a server->client data packet; at that point
    // the first sender is provisionally the client.
    t.register_tcp(1, 1.0, server, client, 5000, ack(), b"response", 68);
    assert_eq!(t.find(Transport::Tcp, 0).unwrap().client, server);

    // Then the real SYN (client -> server) is captured; it corrects the client.
    t.register_tcp(2, 1.05, client, server, 100, syn(), &[], 60);
    let f = t.find(Transport::Tcp, 0).unwrap();
    assert_eq!(f.client, client);
    assert_eq!(f.server(), server);

    // Ordered buffers still reflect the true direction: the early data packet
    // was server -> client, so it belongs in the second (s2c) buffer.
    let (c2s, s2c) = f.ordered_tcp_buffers().unwrap();
    assert!(c2s.reassemble().0.is_empty());
    assert_eq!(s2c.reassemble().0, b"response");
}

#[test]
fn stream_indices_are_per_transport_and_start_at_zero() {
    let a = Endpoint::v4([10, 0, 0, 1], 80);
    let b = Endpoint::v4([10, 0, 0, 2], 50000);
    let c = Endpoint::v4([10, 0, 0, 3], 443);
    let d = Endpoint::v4([10, 0, 0, 4], 50001);
    let mut t = FlowTable::new();

    let tcp0 = t.register_tcp(1, 1.0, a, b, 1, syn(), &[], 60).stream;
    let tcp1 = t.register_tcp(2, 2.0, c, d, 1, syn(), &[], 60).stream;
    let udp0 = t.register_udp(3, 3.0, a, b, b"q", 48).stream;
    let udp1 = t.register_udp(4, 4.0, c, d, b"q", 48).stream;

    assert_eq!(tcp0, 0);
    assert_eq!(tcp1, 1);
    assert_eq!(udp0, 0);
    assert_eq!(udp1, 1);

    // Same endpoints but different transport => separate flows.
    assert_eq!(t.flows().len(), 4);
    assert!(t.find(Transport::Tcp, 0).is_some());
    assert!(t.find(Transport::Tcp, 1).is_some());
    assert!(t.find(Transport::Udp, 0).is_some());
    assert!(t.find(Transport::Udp, 1).is_some());
    assert!(t.find(Transport::Tcp, 2).is_none());
    assert!(t.find(Transport::Udp, 2).is_none());

    // Stream 0 exists for both tcp and udp.
    let both = t.flows_with_stream(0);
    assert_eq!(both.len(), 2);
    let mut protos: Vec<&str> = both.iter().map(|f| f.key.transport.as_str()).collect();
    protos.sort();
    assert_eq!(protos, vec!["tcp", "udp"]);
    assert_eq!(t.flows_with_stream(1).len(), 2);
    assert!(t.flows_with_stream(9).is_empty());
}

#[test]
fn flow_counters_timestamps_and_duration() {
    let client = Endpoint::v4([10, 0, 0, 2], 50000); // key.b
    let server = Endpoint::v4([10, 0, 0, 1], 80); // key.a
    let mut t = FlowTable::new();

    // frame 1: client -> server (B2A), 60 bytes, ts 100.0
    t.register_tcp(1, 100.0, client, server, 1000, syn(), &[], 60);
    // frame 2: server -> client (A2B), 54 bytes, ts 100.5
    t.register_tcp(2, 100.5, server, client, 5000, syn_ack(), &[], 54);
    // frame 3: client -> server (B2A), 40 bytes, ts 100.2
    t.register_tcp(3, 100.2, client, server, 1001, ack(), b"data", 40);
    // frame 4: server -> client (A2B), 70 bytes, ts 99.5 (earlier than first)
    t.register_tcp(4, 99.5, server, client, 5001, ack(), b"resp", 70);

    let f = t.find(Transport::Tcp, 0).unwrap();
    assert_eq!(f.frames, vec![1, 2, 3, 4]);
    assert_eq!(f.packets_b2a, 2);
    assert_eq!(f.packets_a2b, 2);
    assert_eq!(f.bytes_b2a, 100);
    assert_eq!(f.bytes_a2b, 124);
    assert_eq!(f.packet_count(), 4);
    assert_eq!(f.byte_count(), 224);
    approx(f.first_ts, 99.5);
    approx(f.last_ts, 100.5);
    approx(f.duration_s(), 1.0);

    // Only one flow was created; repeated frames merge into it.
    assert_eq!(t.flows().len(), 1);
}

#[test]
fn register_tcp_reports_retransmission_and_out_of_order() {
    let client = Endpoint::v4([10, 0, 0, 2], 50000);
    let server = Endpoint::v4([10, 0, 0, 1], 80);
    let mut t = FlowTable::new();

    // SYN: empty payload never counts as retransmission or out-of-order.
    let o0 = t.register_tcp(1, 1.0, client, server, 1000, syn(), &[], 60);
    assert!(!o0.retransmission && !o0.out_of_order);

    // First data segment seq=1001, 6 bytes -> [1001, 1007)
    let o1 = t.register_tcp(2, 1.1, client, server, 1001, ack(), b"GET / ", 66);
    assert!(!o1.retransmission && !o1.out_of_order);

    // Exact same seq again -> retransmission.
    let o2 = t.register_tcp(3, 1.2, client, server, 1001, ack(), b"GET / ", 66);
    assert!(o2.retransmission);
    assert!(!o2.out_of_order);

    // Contiguous next segment -> neither.
    let o3 = t.register_tcp(4, 1.3, client, server, 1007, ack(), b"HTTP", 64);
    assert!(!o3.retransmission && !o3.out_of_order);

    // Ahead of the highest end -> out of order.
    let o4 = t.register_tcp(5, 1.4, client, server, 1020, ack(), b"late", 64);
    assert!(!o4.retransmission);
    assert!(o4.out_of_order);

    // Partially overlapping earlier segment -> retransmission.
    let o5 = t.register_tcp(6, 1.5, client, server, 1003, ack(), b"T / HT", 66);
    assert!(o5.retransmission);
    assert!(!o5.out_of_order);

    let f = t.find(Transport::Tcp, 0).unwrap();
    let tcp = f.tcp.as_ref().unwrap();
    assert_eq!(tcp.b2a.retransmissions, 2); // frames 3 and 6
    assert_eq!(tcp.b2a.out_of_order, 1); // frame 5
    assert_eq!(tcp.a2b.retransmissions, 0);
    assert_eq!(tcp.a2b.out_of_order, 0);
    assert!(!tcp.a2b.has_data());
    assert!(tcp.b2a.has_data());
}

// ---------------------------------------------------------------------------
// DirBuffer
// ---------------------------------------------------------------------------

#[test]
fn dirbuffer_retransmission_detection() {
    let mut b = DirBuffer::default();
    assert_eq!(b.push(100, b"hello"), (false, false)); // [100,105)
    assert_eq!(b.push(105, b"world"), (false, false)); // [105,110) contiguous
    assert_eq!(b.push(100, b"hello"), (true, false)); // same seq again
    assert_eq!(b.push(103, b"lo"), (true, false)); // partial overlap
    assert_eq!(b.push(110, b"more!"), (false, false)); // contiguous after 110? [110,115)
    assert_eq!(b.push(115, b"!!"), (false, false)); // contiguous
    assert_eq!(b.push(200, b"far"), (false, true)); // ahead of highest end
    assert_eq!(b.push(150, b"mid"), (false, true)); // ahead of highest end (in gap)

    assert_eq!(b.retransmissions, 2);
    assert_eq!(b.out_of_order, 2);
    assert!(b.has_data());

    let (data, gaps) = b.reassemble();
    // Stream layout relative to seq 100: 0..17 contiguous ("helloworldmore!!!"),
    // "mid" at 50..53, "far" at 100..103.
    assert_eq!(data, b"helloworldmore!!!midfar");
    assert_eq!(gaps, vec![(17, 50), (53, 100)]);
}

#[test]
fn dirbuffer_same_seq_keeps_first_seen_bytes() {
    let mut b = DirBuffer::default();
    assert_eq!(b.push(10, b"AAAA"), (false, false));
    assert_eq!(b.push(10, b"ZZZZ"), (true, false));
    let (data, gaps) = b.reassemble();
    assert_eq!(data, b"AAAA");
    assert!(gaps.is_empty());
}

#[test]
fn dirbuffer_wraparound_near_u32_max() {
    let mut b = DirBuffer::default();
    let start = u32::MAX - 4; // 0xFFFF_FFFB
    assert_eq!(b.push(start, b"0123456789"), (false, false)); // end wraps to 5
    assert_eq!(b.push(5, b"abcdef"), (false, false)); // contiguous across wrap
    assert_eq!(b.push(start, b"0123456789"), (true, false)); // retransmission after wrap

    assert_eq!(b.retransmissions, 1);
    assert_eq!(b.out_of_order, 0);

    let (data, gaps) = b.reassemble();
    assert_eq!(data, b"0123456789abcdef");
    assert!(gaps.is_empty());

    // A segment ahead across the wrap is still out-of-order, not negative.
    let mut c = DirBuffer::default();
    c.push(u32::MAX - 1, b"ab"); // [0xFFFFFFFE, 0x1_0000_0000) = [4294967294, 4294967296)
    assert_eq!(c.push(0, b"cd"), (false, false)); // wraps to 2 -> contiguous
    assert_eq!(c.push(10, b"ef"), (false, true)); // ahead of end (2)
    let (data, gaps) = c.reassemble();
    assert_eq!(data, b"abcdef");
    assert_eq!(gaps, vec![(4, 12)]);
}

#[test]
fn dirbuffer_rebase_when_earlier_segment_arrives_later() {
    let mut b = DirBuffer::default();
    assert_eq!(b.push(100, b"HELLO"), (false, false));
    // Earlier, non-overlapping segment arrives later -> rebase, flagged out-of-order.
    assert_eq!(b.push(92, b"01234567"), (false, true));

    let (data, gaps) = b.reassemble();
    assert_eq!(data, b"01234567HELLO");
    assert!(gaps.is_empty());
    assert_eq!(b.retransmissions, 0);
    assert_eq!(b.out_of_order, 1);

    // Earlier segment that partially overlaps existing data -> retransmission.
    let mut c = DirBuffer::default();
    assert_eq!(c.push(100, b"HELLO"), (false, false));
    assert_eq!(c.push(95, b"0123456789"), (true, false)); // covers 95..105
    let (data, _gaps) = c.reassemble();
    // The late segment starts earlier, so its bytes occupy 95..105 in the
    // seq-ordered reassembly (rebase + lower-offset segment wins the overlap).
    assert_eq!(data, b"0123456789");
}

#[test]
fn dirbuffer_reassemble_orders_by_seq_and_reports_gaps() {
    let mut b = DirBuffer::default();
    assert_eq!(b.push(100, b"ccc"), (false, false));
    assert_eq!(b.push(0, b"aaa"), (false, true)); // rebase
    assert_eq!(b.push(50, b"bbb"), (false, true)); // fills middle; still ooo

    let (data, gaps) = b.reassemble();
    assert_eq!(data, b"aaabbbccc");
    assert_eq!(gaps, vec![(3, 50), (53, 100)]);

    // Duplicate overlapping retransmission is deduped.
    let mut d = DirBuffer::default();
    d.push(1000, b"abcdef");
    d.push(1003, b"defghi"); // overlaps tail
    let (data, gaps) = d.reassemble();
    assert_eq!(data, b"abcdefghi");
    assert!(gaps.is_empty());
}

#[test]
fn dirbuffer_empty_and_single_segment() {
    let mut b = DirBuffer::default();
    assert!(!b.has_data());
    let (data, gaps) = b.reassemble();
    assert!(data.is_empty());
    assert!(gaps.is_empty());

    // Empty payloads are ignored entirely.
    assert_eq!(b.push(42, &[]), (false, false));
    assert_eq!(b.retransmissions, 0);
    assert_eq!(b.out_of_order, 0);
    assert!(!b.has_data());
    assert!(b.reassemble().0.is_empty());

    // Single segment round-trips, including an initial gap space.
    let mut s = DirBuffer::default();
    assert_eq!(s.push(77, b"single"), (false, false));
    let (data, gaps) = s.reassemble();
    assert_eq!(data, b"single");
    assert!(gaps.is_empty());
    assert!(s.has_data());
}

// ---------------------------------------------------------------------------
// Follow
// ---------------------------------------------------------------------------

#[test]
fn follow_tcp_orders_client_to_server_first() {
    let client = Endpoint::v4([10, 0, 0, 2], 50000);
    let server = Endpoint::v4([10, 0, 0, 1], 80);
    let mut t = FlowTable::new();

    t.register_tcp(1, 1.0, client, server, 1000, syn(), &[], 60);
    t.register_tcp(2, 1.01, server, client, 5000, syn_ack(), &[], 60);
    let req = b"GET / HTTP/1.0\r\n\r\n";
    let resp = b"HTTP/1.0 200 OK\r\n";
    t.register_tcp(3, 1.02, client, server, 1001, ack(), req, 60 + req.len());
    t.register_tcp(4, 1.03, server, client, 5001, ack(), resp, 60 + resp.len());

    let res = t.follow(0, FollowMode::Ascii, 1024).unwrap();
    assert_eq!(res.stream, 0);
    assert_eq!(res.transport, "tcp");
    assert_eq!(res.directions.len(), 2);

    let c2s = &res.directions[0];
    assert_eq!(c2s.label, "client -> server");
    assert_eq!(c2s.from, client);
    assert_eq!(c2s.to, server);
    assert_eq!(c2s.bytes, req.len());
    assert_eq!(c2s.content, "GET / HTTP/1.0\r\n\r\n");
    assert!(!c2s.truncated);
    assert!(c2s.gaps.is_empty());

    let s2c = &res.directions[1];
    assert_eq!(s2c.label, "server -> client");
    assert_eq!(s2c.from, server);
    assert_eq!(s2c.to, client);
    assert_eq!(s2c.bytes, resp.len());
    assert_eq!(s2c.content, "HTTP/1.0 200 OK\r\n");
    assert!(!s2c.truncated);
    assert!(s2c.gaps.is_empty());

    // Hex mode renders spaced hex.
    let hex = t.follow(0, FollowMode::Hex, 1024).unwrap();
    assert_eq!(hex.directions[0].content, hex_spaced(req));
    assert_eq!(hex.directions[1].content, hex_spaced(resp));

    // Raw mode passes UTF-8 through.
    let raw = t.follow(0, FollowMode::Raw, 1024).unwrap();
    assert_eq!(raw.directions[0].content, String::from_utf8_lossy(req));
    assert_eq!(raw.directions[1].content, String::from_utf8_lossy(resp));

    // Limit truncates and sets the flag.
    let lim = t.follow(0, FollowMode::Ascii, 5).unwrap();
    assert!(lim.directions[0].truncated);
    assert_eq!(lim.directions[0].bytes, 5);
    assert_eq!(lim.directions[0].content, "GET /");
    assert!(lim.directions[1].truncated);
    assert_eq!(lim.directions[1].bytes, 5);
    assert_eq!(lim.directions[1].content, "HTTP/");

    // Limit exactly equal to the payload is not truncation.
    let exact = t.follow(0, FollowMode::Ascii, req.len()).unwrap();
    assert!(!exact.directions[0].truncated);
    assert_eq!(exact.directions[0].bytes, req.len());
}

#[test]
fn follow_tcp_binary_render_and_gaps() {
    let client = Endpoint::v4([10, 0, 0, 2], 40123);
    let server = Endpoint::v4([10, 0, 0, 1], 443);
    let mut t = FlowTable::new();

    t.register_tcp(1, 1.0, client, server, 100, syn(), &[], 60);
    // client -> server: binary bytes
    t.register_tcp(2, 1.1, client, server, 101, ack(), b"\x00\xffA\n", 64);
    // server -> client: out-of-order segment leaves a gap [2,10)
    t.register_tcp(3, 1.2, server, client, 700, ack(), b"AA", 62);
    t.register_tcp(4, 1.3, server, client, 710, ack(), b"BB", 62);

    let ascii = t.follow(0, FollowMode::Ascii, 1024).unwrap();
    assert_eq!(ascii.directions[0].content, "..A\n");
    assert_eq!(ascii.directions[0].bytes, 4);
    let s2c = &ascii.directions[1];
    assert_eq!(s2c.content, "AABB");
    assert_eq!(s2c.bytes, 4);
    assert_eq!(s2c.gaps, vec![(2, 10)]);

    let hex = t.follow(0, FollowMode::Hex, 1024).unwrap();
    assert_eq!(hex.directions[0].content, "00 ff 41 0a");
    assert_eq!(hex.directions[1].gaps, vec![(2, 10)]);

    let raw = t.follow(0, FollowMode::Raw, 1024).unwrap();
    assert_eq!(raw.directions[0].content, "\u{0}\u{fffd}A\n");
}

#[test]
fn follow_unknown_stream_is_none() {
    let mut t = FlowTable::new();
    t.register_tcp(1, 1.0, Endpoint::v4([1, 1, 1, 1], 1234), Endpoint::v4([2, 2, 2, 2], 80), 1, syn(), &[], 60);
    assert!(t.follow(0, FollowMode::Ascii, 1024).is_some());
    assert!(t.follow(7, FollowMode::Ascii, 1024).is_none());
}

#[test]
fn follow_udp_concatenates_per_direction_regardless_of_endpoint_order() {
    // Case 1: first sender is the HIGHER endpoint (src > dst on the first datagram).
    {
        let client = Endpoint::v4([10, 0, 0, 5], 5353);
        let server = Endpoint::v4([10, 0, 0, 1], 53);
        let mut t = FlowTable::new();

        let o = t.register_udp(1, 1.0, client, server, b"query1|", 50);
        assert_eq!(o.stream, 0);
        assert_eq!(o.direction, Direction::B2A); // client > server => key.a = server
        t.register_udp(2, 1.1, server, client, b"answer1|", 60);
        t.register_udp(3, 1.2, client, server, b"query2", 48);

        let res = t.follow(0, FollowMode::Raw, 1024).unwrap();
        assert_eq!(res.stream, 0);
        assert_eq!(res.transport, "udp");
        assert_eq!(res.directions.len(), 2);
        assert_eq!(res.directions[0].label, "client -> server");
        assert_eq!(res.directions[0].from, client);
        assert_eq!(res.directions[0].to, server);
        assert_eq!(res.directions[0].content, "query1|query2");
        assert_eq!(res.directions[0].bytes, 13);
        assert!(res.directions[0].gaps.is_empty());
        assert_eq!(res.directions[1].label, "server -> client");
        assert_eq!(res.directions[1].from, server);
        assert_eq!(res.directions[1].to, client);
        assert_eq!(res.directions[1].content, "answer1|");
        assert_eq!(res.directions[1].bytes, 8);
    }

    // Case 2: first sender is the LOWER endpoint (src < dst on the first datagram).
    {
        let client = Endpoint::v4([10, 0, 0, 1], 5000);
        let server = Endpoint::v4([10, 0, 0, 9], 53);
        let mut t = FlowTable::new();

        let o = t.register_udp(1, 1.0, client, server, b"hello|", 50);
        assert_eq!(o.stream, 0);
        assert_eq!(o.direction, Direction::A2B);
        t.register_udp(2, 1.1, server, client, b"world|", 60);
        t.register_udp(3, 1.2, client, server, b"again", 48);

        let res = t.follow(0, FollowMode::Raw, 1024).unwrap();
        assert_eq!(res.transport, "udp");
        assert_eq!(res.directions[0].label, "client -> server");
        assert_eq!(res.directions[0].from, client);
        assert_eq!(res.directions[0].to, server);
        assert_eq!(res.directions[0].content, "hello|again");
        assert_eq!(res.directions[0].bytes, 11);
        assert_eq!(res.directions[1].label, "server -> client");
        assert_eq!(res.directions[1].content, "world|");
        assert_eq!(res.directions[1].bytes, 6);

        // Truncation works for UDP too.
        let lim = t.follow(0, FollowMode::Raw, 5).unwrap();
        assert!(lim.directions[0].truncated);
        assert_eq!(lim.directions[0].content, "hello");
        assert_eq!(lim.directions[0].bytes, 5);
        assert!(lim.directions[1].truncated);
        assert_eq!(lim.directions[1].bytes, 5);
    }

    // Case 3: first datagram is sent by the "server" side (policy: first sender
    // is treated as the client for UDP).
    {
        let responder = Endpoint::v4([10, 0, 0, 5], 53);
        let initiator = Endpoint::v4([10, 0, 0, 2], 40000);
        let mut t = FlowTable::new();

        t.register_udp(1, 1.0, responder, initiator, b"srv|", 50);
        t.register_udp(2, 1.1, initiator, responder, b"cli|", 50);

        let res = t.follow(0, FollowMode::Raw, 1024).unwrap();
        assert_eq!(res.directions[0].from, responder);
        assert_eq!(res.directions[0].to, initiator);
        assert_eq!(res.directions[0].content, "srv|");
        assert_eq!(res.directions[1].from, initiator);
        assert_eq!(res.directions[1].to, responder);
        assert_eq!(res.directions[1].content, "cli|");
    }
}

// ---------------------------------------------------------------------------
// total_gaps
// ---------------------------------------------------------------------------

#[test]
fn total_gaps_sums_gap_ranges_across_tcp_flows() {
    let mut t = FlowTable::new();

    // Flow 0: two gaps in one direction.
    let a = Endpoint::v4([10, 0, 0, 1], 80);
    let b = Endpoint::v4([10, 0, 0, 2], 50000);
    t.register_tcp(1, 1.0, a, b, 1000, ack(), b"AAAA", 60); // [1000,1004) rel 0..4
    t.register_tcp(2, 1.1, a, b, 1010, ack(), b"BBBB", 60); // rel 10..14  gap (4,10)
    t.register_tcp(3, 1.2, a, b, 1030, ack(), b"CCCC", 60); // rel 30..34  gap (14,30)
    // Reverse direction is contiguous.
    t.register_tcp(4, 1.3, b, a, 5000, ack(), b"ok", 56); // rel 0..2
    assert_eq!(t.total_gaps(), 2);

    // Flow 1: one gap.
    let c = Endpoint::v4([10, 0, 0, 3], 80);
    let d = Endpoint::v4([10, 0, 0, 4], 50001);
    t.register_tcp(5, 2.0, c, d, 100, ack(), b"XX", 56); // rel 0..2
    t.register_tcp(6, 2.1, c, d, 110, ack(), b"YY", 56); // rel 10..12 gap (2,10)
    assert_eq!(t.total_gaps(), 3);

    // Flow 2: no gaps at all -> contributes 0.
    let e = Endpoint::v4([10, 0, 0, 5], 80);
    let f = Endpoint::v4([10, 0, 0, 6], 50002);
    t.register_tcp(7, 3.0, e, f, 1, ack(), b"ZZ", 56);
    t.register_tcp(8, 3.1, e, f, 3, ack(), b"ZZ", 56);
    assert_eq!(t.total_gaps(), 3);

    // A UDP-only table reports zero gaps.
    let mut u = FlowTable::new();
    u.register_udp(1, 1.0, a, b, b"x", 48);
    assert_eq!(u.total_gaps(), 0);
}
