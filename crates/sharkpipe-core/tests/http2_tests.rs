//! HTTP/2 (frame layer + HPACK) tests for M9a.
//! HPACK vectors come from RFC 7541 Appendix C.

use sharkpipe_core::dissect::http2::{dissect_stream, huffman_decode, HpackDecoder};
use sharkpipe_core::stream::{ByteStream, StreamEvent};
use sharkpipe_core::types::{FieldValue, Severity};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn hex(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(clean.len() % 2 == 0, "odd hex length");
    clean
        .chunks(2)
        .map(|c| {
            let hi = (c[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (c[1] as char).to_digit(16).expect("hex") as u8;
            (hi << 4) | lo
        })
        .collect()
}

fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

fn frame(ftype: u8, flags: u8, streamid: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    assert!(len <= 0xff_ffff);
    let mut v = vec![
        (len >> 16) as u8,
        (len >> 8) as u8,
        len as u8,
        ftype,
        flags,
        ((streamid >> 24) & 0x7f) as u8,
        (streamid >> 16) as u8,
        (streamid >> 8) as u8,
        streamid as u8,
    ];
    v.extend_from_slice(payload);
    v
}

fn field_u64(ev: &StreamEvent, name: &str) -> Option<u64> {
    ev.layer.fields.iter().find(|f| f.name == name).and_then(|f| match f.value {
        FieldValue::U64(v) => Some(v),
        _ => None,
    })
}

fn field_str(ev: &StreamEvent, name: &str) -> Option<String> {
    ev.layer
        .fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| f.value.as_str())
        .map(|s| s.to_string())
}

fn field_strs(ev: &StreamEvent, name: &str) -> Vec<String> {
    ev.layer
        .fields
        .iter()
        .filter(|f| f.name == name)
        .map(|f| f.value.as_str().unwrap_or("").to_string())
        .collect()
}

fn events_at(events: &[StreamEvent], frame: u32) -> Vec<&StreamEvent> {
    events.iter().filter(|e| e.frame == frame).collect()
}

fn find_event<'a>(events: &'a [StreamEvent], frame: u32, ftype: u64) -> &'a StreamEvent {
    events
        .iter()
        .find(|e| e.frame == frame && field_u64(e, "http2.type") == Some(ftype))
        .unwrap_or_else(|| {
            panic!(
                "no event frame={} type={} in {:?}",
                frame,
                ftype,
                events
                    .iter()
                    .map(|e| (e.frame, field_u64(e, "http2.type"), e.info.clone()))
                    .collect::<Vec<_>>()
            )
        })
}

fn has_note(ev: &StreamEvent, substr: &str) -> bool {
    ev.layer
        .expert
        .iter()
        .any(|x| x.severity == Severity::Note && x.message.contains(substr))
}

// ---------- HPACK RFC 7541 Appendix C vectors ----------

#[test]
fn hpack_c2_literal_examples() {
    // C.2.1 Literal Header Field with Indexing: custom-key: custom-header
    let mut d = HpackDecoder::new();
    let r = d
        .decode(&hex(
            "400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572",
        ))
        .unwrap();
    assert_eq!(r, pairs(&[("custom-key", "custom-header")]));
    assert_eq!(d.dynamic_table(), pairs(&[("custom-key", "custom-header")]));
    assert_eq!(d.dynamic_table_size(), 55);

    // C.2.2 Literal Header Field without Indexing: :path: /sample/path
    let mut d = HpackDecoder::new();
    let r = d
        .decode(&hex("040c 2f73 616d 706c 652f 7061 7468"))
        .unwrap();
    assert_eq!(r, pairs(&[(":path", "/sample/path")]));
    assert!(d.dynamic_table().is_empty());
    assert_eq!(d.dynamic_table_size(), 0);

    // C.2.3 Literal Header Field Never Indexed: password: secret
    let mut d = HpackDecoder::new();
    let r = d
        .decode(&hex("1008 7061 7373 776f 7264 0673 6563 7265 74"))
        .unwrap();
    assert_eq!(r, pairs(&[("password", "secret")]));
    assert!(d.dynamic_table().is_empty());
    assert_eq!(d.dynamic_table_size(), 0);

    // C.2.4 Indexed Header Field: :method: GET
    let mut d = HpackDecoder::new();
    let r = d.decode(&hex("82")).unwrap();
    assert_eq!(r, pairs(&[(":method", "GET")]));
    assert!(d.dynamic_table().is_empty());
}

#[test]
fn hpack_c3_requests_without_huffman() {
    let mut d = HpackDecoder::new();

    // C.3.1 First Request
    let r1 = d
        .decode(&hex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d"))
        .unwrap();
    assert_eq!(
        r1,
        pairs(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
        ])
    );
    assert_eq!(d.dynamic_table(), pairs(&[(":authority", "www.example.com")]));
    assert_eq!(d.dynamic_table_size(), 57);

    // C.3.2 Second Request
    let r2 = d.decode(&hex("8286 84be 5808 6e6f 2d63 6163 6865")).unwrap();
    assert_eq!(
        r2,
        pairs(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
            ("cache-control", "no-cache"),
        ])
    );
    assert_eq!(
        d.dynamic_table(),
        pairs(&[
            ("cache-control", "no-cache"),
            (":authority", "www.example.com"),
        ])
    );
    assert_eq!(d.dynamic_table_size(), 110);

    // C.3.3 Third Request
    let r3 = d
        .decode(&hex(
            "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
        ))
        .unwrap();
    assert_eq!(
        r3,
        pairs(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/index.html"),
            (":authority", "www.example.com"),
            ("custom-key", "custom-value"),
        ])
    );
    assert_eq!(
        d.dynamic_table(),
        pairs(&[
            ("custom-key", "custom-value"),
            ("cache-control", "no-cache"),
            (":authority", "www.example.com"),
        ])
    );
    assert_eq!(d.dynamic_table_size(), 164);
}

#[test]
fn hpack_c4_requests_with_huffman() {
    let mut d = HpackDecoder::new();

    // C.4.1 First Request (www.example.com huffman)
    let r1 = d
        .decode(&hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"))
        .unwrap();
    assert_eq!(
        r1,
        pairs(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
        ])
    );
    assert_eq!(d.dynamic_table_size(), 57);

    // C.4.2 Second Request (no-cache huffman)
    let r2 = d.decode(&hex("8286 84be 5886 a8eb 1064 9cbf")).unwrap();
    assert_eq!(
        r2,
        pairs(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
            ("cache-control", "no-cache"),
        ])
    );
    assert_eq!(d.dynamic_table_size(), 110);

    // C.4.3 Third Request (custom-key / custom-value huffman)
    let r3 = d
        .decode(&hex(
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
        ))
        .unwrap();
    assert_eq!(
        r3,
        pairs(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/index.html"),
            (":authority", "www.example.com"),
            ("custom-key", "custom-value"),
        ])
    );
    assert_eq!(d.dynamic_table_size(), 164);
}

#[test]
fn hpack_c5_responses_table_size_256() {
    let mut d = HpackDecoder::new();
    // Dynamic table size update: 256 (5-bit prefix: 31, then 225 -> 0xe1 0x01)
    let size_update = hex("3f e1 01");

    // C.5.1 First Response
    let mut b1 = size_update.clone();
    b1.extend(hex(
        "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 \
         2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70 \
         6c65 2e63 6f6d",
    ));
    let r1 = d.decode(&b1).unwrap();
    assert_eq!(d.max_table_size(), 256);
    assert_eq!(
        r1,
        pairs(&[
            (":status", "302"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("location", "https://www.example.com"),
        ])
    );
    assert_eq!(
        d.dynamic_table(),
        pairs(&[
            ("location", "https://www.example.com"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("cache-control", "private"),
            (":status", "302"),
        ])
    );
    assert_eq!(d.dynamic_table_size(), 222);

    // C.5.2 Second Response (evicts :status: 302)
    let r2 = d.decode(&hex("4803 3330 37c1 c0bf")).unwrap();
    assert_eq!(
        r2,
        pairs(&[
            (":status", "307"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("location", "https://www.example.com"),
        ])
    );
    assert_eq!(
        d.dynamic_table(),
        pairs(&[
            (":status", "307"),
            ("location", "https://www.example.com"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("cache-control", "private"),
        ])
    );
    assert_eq!(d.dynamic_table_size(), 222);

    // C.5.3 Third Response (multiple evictions)
    let r3 = d
        .decode(&hex(
            "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3220 474d \
             54c0 5a04 677a 6970 7738 666f 6f3d 4153 444a 4b48 514b 425a 584f 5157 454f 5049 \
             5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 3630 303b 2076 6572 7369 6f6e \
             3d31",
        ))
        .unwrap();
    assert_eq!(
        r3,
        pairs(&[
            (":status", "200"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
            ("location", "https://www.example.com"),
            ("content-encoding", "gzip"),
            (
                "set-cookie",
                "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
            ),
        ])
    );
    assert_eq!(d.dynamic_table_size(), 215);
    assert_eq!(
        d.dynamic_table(),
        pairs(&[
            (
                "set-cookie",
                "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
            ),
            ("content-encoding", "gzip"),
            ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
        ])
    );
}

#[test]
fn hpack_c6_responses_with_huffman() {
    let mut d = HpackDecoder::new();
    let size_update = hex("3f e1 01");

    // C.6.1 First Response
    let mut b1 = size_update;
    b1.extend(hex(
        "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 \
         2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
    ));
    let r1 = d.decode(&b1).unwrap();
    assert_eq!(d.max_table_size(), 256);
    assert_eq!(
        r1,
        pairs(&[
            (":status", "302"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("location", "https://www.example.com"),
        ])
    );
    assert_eq!(d.dynamic_table_size(), 222);

    // C.6.2 Second Response
    let r2 = d.decode(&hex("4883 640e ffc1 c0bf")).unwrap();
    assert_eq!(
        r2,
        pairs(&[
            (":status", "307"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("location", "https://www.example.com"),
        ])
    );
    assert_eq!(d.dynamic_table_size(), 222);

    // C.6.3 Third Response
    let r3 = d
        .decode(&hex(
            "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab \
             77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f \
             9587 3160 65c0 03ed 4ee5 b106 3d50 07",
        ))
        .unwrap();
    assert_eq!(
        r3,
        pairs(&[
            (":status", "200"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
            ("location", "https://www.example.com"),
            ("content-encoding", "gzip"),
            (
                "set-cookie",
                "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
            ),
        ])
    );
    assert_eq!(d.dynamic_table_size(), 215);
}

#[test]
fn huffman_strings_and_errors() {
    assert_eq!(
        huffman_decode(&hex("f1e3c2e5f23a6ba0ab90f4ff")).unwrap(),
        "www.example.com"
    );
    assert_eq!(huffman_decode(&hex("a8eb10649cbf")).unwrap(), "no-cache");
    assert_eq!(
        huffman_decode(&hex("25a849e95ba97d7f")).unwrap(),
        "custom-key"
    );
    assert_eq!(
        huffman_decode(&hex("25a849e95bb8e8b4bf")).unwrap(),
        "custom-value"
    );
    assert_eq!(huffman_decode(&hex("aec3771a4b")).unwrap(), "private");
    assert_eq!(huffman_decode(&hex("6402")).unwrap(), "302");
    assert_eq!(huffman_decode(&hex("640eff")).unwrap(), "307");
    assert_eq!(huffman_decode(&hex("9bd9ab")).unwrap(), "gzip");
    assert_eq!(huffman_decode(&[]).unwrap(), "");

    // 'a' (00011) + 3 bits of all-ones EOS padding is valid.
    assert_eq!(huffman_decode(&hex("1f")).unwrap(), "a");
    // Non-ones padding is invalid.
    assert!(huffman_decode(&hex("00")).is_err());
    // EOS symbol inside the string is invalid.
    assert!(huffman_decode(&hex("ffff ffff")).is_err());
    // Code with no matching entry in the table.
    assert!(huffman_decode(&hex("fe")).is_err());
}

#[test]
fn hpack_decode_errors_and_size_update() {
    // Size update alone is a valid empty header block.
    let mut d = HpackDecoder::new();
    let r = d.decode(&hex("3f e1 01")).unwrap();
    assert!(r.is_empty());
    assert_eq!(d.max_table_size(), 256);

    // Out-of-range index errors without panicking.
    let mut d = HpackDecoder::new();
    let err = d.decode(&hex("82c1")).unwrap_err();
    assert!(err.contains("out of range"), "err = {}", err);

    // Truncated string literal errors.
    let mut d = HpackDecoder::new();
    assert!(d.decode(&hex("400a 6375")).is_err());

    // Size update after a header field is rejected.
    let mut d = HpackDecoder::new();
    assert!(d.decode(&hex("8220")).is_err());

    // A header field larger than max table size clears the table instead of erroring.
    let mut d = HpackDecoder::new();
    d.set_max_table_size(32);
    let r = d
        .decode(&hex("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572"))
        .unwrap();
    assert_eq!(r, pairs(&[("custom-key", "custom-header")]));
    assert_eq!(d.dynamic_table_size(), 0);
    assert!(d.dynamic_table().is_empty());
}

// ---------- Frame layer ----------

#[test]
fn h2c_request_response_flow_and_frame_attribution() {
    let mut c2s = ByteStream::new();
    let mut s2c = ByteStream::new();

    // Frame 1: client connection preface.
    c2s.push(1, PREFACE);
    // Frame 2: SETTINGS INITIAL_WINDOW_SIZE = 65535.
    c2s.push(2, &frame(0x4, 0x0, 0, &hex("0004 0000 ffff")));
    // Frames 3-4: HEADERS (C.4.1 huffman request) split across two TCP frames.
    let headers1 = frame(
        0x1,
        0x5,
        1,
        &hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"),
    );
    c2s.push(3, &headers1[..12]);
    c2s.push(4, &headers1[12..]);
    // Frame 5: second request reusing the dynamic table (C.4.2).
    c2s.push(5, &frame(0x1, 0x5, 3, &hex("8286 84be 5886 a8eb 1064 9cbf")));
    // Frame 6: DATA.
    c2s.push(6, &frame(0x0, 0x1, 1, b"hello"));

    // Server direction with its own dynamic table.
    // Frame 7: :status 200 + literal indexed "content-type: text/plain".
    s2c.push(
        7,
        &frame(0x1, 0x4, 1, &hex("885f 0a74 6578 742f 706c 6169 6e")),
    );
    // Frame 8: :status 200 + content-type via server dynamic index 62 (0xbe).
    s2c.push(8, &frame(0x1, 0x4, 3, &hex("88be")));

    let mut events = Vec::new();
    dissect_stream(&c2s, &s2c, &mut events);

    // Preface produces no event; nothing completes on frame 3 (HEADERS split).
    assert!(events_at(&events, 1).is_empty());
    assert!(events_at(&events, 3).is_empty());
    assert_eq!(events.len(), 6);

    // Frame 2: SETTINGS.
    let ev = find_event(&events, 2, 4);
    assert_eq!(ev.layer.protocol, "http2");
    assert_eq!(ev.layer.name, "HTTP/2");
    assert_eq!(ev.info.as_deref(), Some("SETTINGS"));
    assert_eq!(field_str(ev, "http2.flags").as_deref(), Some("0x0"));
    assert_eq!(field_u64(ev, "http2.streamid"), Some(0));
    assert_eq!(field_u64(ev, "http2.length"), Some(6));
    assert_eq!(field_u64(ev, "http2.settings.id"), Some(4));
    assert_eq!(field_u64(ev, "http2.settings.value"), Some(65535));

    // Frame 4: HEADERS completed on frame 4.
    let ev = find_event(&events, 4, 1);
    assert_eq!(ev.info.as_deref(), Some("HEADERS[1] GET http://www.example.com/"));
    assert_eq!(field_str(ev, "http2.flags").as_deref(), Some("0x5"));
    assert_eq!(field_u64(ev, "http2.streamid"), Some(1));
    assert_eq!(field_u64(ev, "http2.length"), Some(17));
    assert_eq!(field_str(ev, "http2.headers.method").as_deref(), Some("GET"));
    assert_eq!(field_str(ev, "http2.headers.scheme").as_deref(), Some("http"));
    assert_eq!(field_str(ev, "http2.headers.path").as_deref(), Some("/"));
    assert_eq!(
        field_str(ev, "http2.headers.authority").as_deref(),
        Some("www.example.com")
    );
    assert!(field_strs(ev, "http2.header.name").is_empty());

    // Frame 5: second request, authority from client dynamic table.
    let ev = find_event(&events, 5, 1);
    assert_eq!(ev.info.as_deref(), Some("HEADERS[3] GET http://www.example.com/"));
    assert_eq!(
        field_str(ev, "http2.headers.authority").as_deref(),
        Some("www.example.com")
    );
    assert_eq!(
        field_strs(ev, "http2.header.name"),
        vec!["cache-control".to_string()]
    );
    assert_eq!(
        field_strs(ev, "http2.header.value"),
        vec!["no-cache".to_string()]
    );

    // Frame 6: DATA.
    let ev = find_event(&events, 6, 0);
    assert_eq!(ev.info.as_deref(), Some("DATA[1] len=5"));
    assert_eq!(field_u64(ev, "http2.data.len"), Some(5));
    assert_eq!(field_u64(ev, "http2.length"), Some(5));
    assert_eq!(field_u64(ev, "http2.streamid"), Some(1));
    assert_eq!(field_str(ev, "http2.flags").as_deref(), Some("0x1"));

    // Frame 7: response headers.
    let ev = find_event(&events, 7, 1);
    assert_eq!(ev.info.as_deref(), Some("HEADERS[1] 200 OK"));
    assert_eq!(field_str(ev, "http2.headers.status").as_deref(), Some("200"));
    assert_eq!(
        field_strs(ev, "http2.header.name"),
        vec!["content-type".to_string()]
    );
    assert_eq!(
        field_strs(ev, "http2.header.value"),
        vec!["text/plain".to_string()]
    );

    // Frame 8: response on another stream via server dynamic table.
    let ev = find_event(&events, 8, 1);
    assert_eq!(ev.info.as_deref(), Some("HEADERS[3] 200 OK"));
    assert_eq!(field_str(ev, "http2.headers.status").as_deref(), Some("200"));
    assert_eq!(
        field_strs(ev, "http2.header.name"),
        vec!["content-type".to_string()]
    );
    assert_eq!(
        field_strs(ev, "http2.header.value"),
        vec!["text/plain".to_string()]
    );
}

#[test]
fn headers_spanning_continuation_frames() {
    let mut c2s = ByteStream::new();
    let s2c = ByteStream::new();
    c2s.push(1, PREFACE);

    let block = hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff");
    let (a, rest) = block.split_at(6);
    let (b, c) = rest.split_at(5);

    // Frame 2: HEADERS without END_HEADERS (flags END_STREAM only).
    c2s.push(2, &frame(0x1, 0x1, 1, a));
    // Frame 3: CONTINUATION without END_HEADERS.
    c2s.push(3, &frame(0x9, 0x0, 1, b));
    // Frame 4: CONTINUATION with END_HEADERS.
    c2s.push(4, &frame(0x9, 0x4, 1, c));

    let mut events = Vec::new();
    dissect_stream(&c2s, &s2c, &mut events);

    // HEADERS not emitted until the block completes.
    assert!(events_at(&events, 1).is_empty());
    assert!(events_at(&events, 2).is_empty());

    // Frame 3: just the CONTINUATION event.
    let f3 = events_at(&events, 3);
    assert_eq!(f3.len(), 1);
    assert_eq!(field_u64(f3[0], "http2.type"), Some(9));
    assert_eq!(f3[0].info.as_deref(), Some("CONTINUATION"));
    assert_eq!(field_u64(f3[0], "http2.length"), Some(5));
    assert_eq!(field_u64(f3[0], "http2.streamid"), Some(1));

    // Frame 4: CONTINUATION event plus the HEADERS event completed there.
    let f4 = events_at(&events, 4);
    assert_eq!(f4.len(), 2);
    assert_eq!(field_u64(f4[0], "http2.type"), Some(9));
    assert_eq!(field_str(f4[0], "http2.flags").as_deref(), Some("0x4"));
    assert_eq!(f4[0].info.as_deref(), Some("CONTINUATION"));

    let hdr = f4[1];
    assert_eq!(field_u64(hdr, "http2.type"), Some(1));
    assert_eq!(field_str(hdr, "http2.flags").as_deref(), Some("0x1"));
    assert_eq!(field_u64(hdr, "http2.streamid"), Some(1));
    // Length is that of the original HEADERS frame.
    assert_eq!(field_u64(hdr, "http2.length"), Some(6));
    assert_eq!(
        hdr.info.as_deref(),
        Some("HEADERS[1] GET http://www.example.com/")
    );
    assert_eq!(field_str(hdr, "http2.headers.method").as_deref(), Some("GET"));
    assert_eq!(field_str(hdr, "http2.headers.scheme").as_deref(), Some("http"));
    assert_eq!(field_str(hdr, "http2.headers.path").as_deref(), Some("/"));
    assert_eq!(
        field_str(hdr, "http2.headers.authority").as_deref(),
        Some("www.example.com")
    );

    // Ordering: the HEADERS event comes after the CONTINUATION event on frame 4
    // so its info wins when attached to the frame.
    let idx_headers = events
        .iter()
        .position(|e| e.frame == 4 && field_u64(e, "http2.type") == Some(1))
        .unwrap();
    let idx_cont = events
        .iter()
        .position(|e| e.frame == 4 && field_u64(e, "http2.type") == Some(9))
        .unwrap();
    assert!(idx_cont < idx_headers);
}

#[test]
fn headers_padded_priority_and_unknown_status() {
    let c2s = ByteStream::new();
    let mut s2c = ByteStream::new();

    // Frame 1: HEADERS with PADDED|PRIORITY|END_HEADERS (0x2c), :status 302.
    let mut payload = vec![3u8]; // pad length
    payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x0f]); // priority
    payload.extend_from_slice(&hex("4803 3330 32")); // :status: 302
    payload.extend_from_slice(&[0, 0, 0]); // padding
    s2c.push(1, &frame(0x1, 0x2c, 1, &payload));

    // Frame 2: unknown status 999 -> generic info form.
    s2c.push(2, &frame(0x1, 0x4, 3, &hex("4803 3939 39")));

    let mut events = Vec::new();
    dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 2);

    let ev = find_event(&events, 1, 1);
    assert_eq!(ev.info.as_deref(), Some("HEADERS[1] 302 Found"));
    assert_eq!(field_str(ev, "http2.flags").as_deref(), Some("0x2c"));
    assert_eq!(field_u64(ev, "http2.length"), Some(14));
    assert_eq!(field_str(ev, "http2.headers.status").as_deref(), Some("302"));

    let ev = find_event(&events, 2, 1);
    assert_eq!(ev.info.as_deref(), Some("HEADERS[3] status 999"));
    assert_eq!(field_str(ev, "http2.headers.status").as_deref(), Some("999"));
}

#[test]
fn directions_have_independent_dynamic_tables() {
    let mut c2s = ByteStream::new();
    let mut s2c = ByteStream::new();

    // Client frame 1: inserts :authority www.example.com into client table.
    c2s.push(1, PREFACE);
    c2s.push(
        2,
        &frame(
            0x1,
            0x4,
            1,
            &hex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d"),
        ),
    );
    // Client frame 3: index 62 (0xbe) refers to client's :authority.
    c2s.push(3, &frame(0x1, 0x4, 3, &hex("8286 84be")));

    // Server frame 4: inserts x-test: aaa into server table.
    s2c.push(
        4,
        &frame(0x1, 0x4, 1, &hex("4006 782d 7465 7374 0361 6161")),
    );
    // Server frame 5: index 62 (0xbe) refers to server's x-test: aaa, NOT
    // the client's :authority.
    s2c.push(5, &frame(0x1, 0x4, 3, &hex("88be")));

    let mut events = Vec::new();
    dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 4);

    let ev = find_event(&events, 3, 1);
    assert_eq!(
        field_str(ev, "http2.headers.authority").as_deref(),
        Some("www.example.com")
    );
    assert_eq!(ev.info.as_deref(), Some("HEADERS[3] GET http://www.example.com/"));
    assert!(field_strs(ev, "http2.header.name").is_empty());

    let ev = find_event(&events, 5, 1);
    assert_eq!(max_status(ev), "200");
    assert_eq!(
        field_strs(ev, "http2.header.name"),
        vec!["x-test".to_string()]
    );
    assert_eq!(field_strs(ev, "http2.header.value"), vec!["aaa".to_string()]);
    assert!(field_str(ev, "http2.headers.authority").is_none());
    assert_eq!(ev.info.as_deref(), Some("HEADERS[3] 200 OK"));

    fn max_status(ev: &StreamEvent) -> String {
        field_str(ev, "http2.headers.status").unwrap_or_default()
    }
}

#[test]
fn settings_ack_empty_and_other_frame_types() {
    let mut c2s = ByteStream::new();
    let s2c = ByteStream::new();
    c2s.push(1, PREFACE);
    // Frame 2: SETTINGS with two entries (id 1 = 4096, id 3 = 100).
    let mut sp = Vec::new();
    sp.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x10, 0x00]);
    sp.extend_from_slice(&[0x00, 0x03, 0x00, 0x00, 0x00, 0x64]);
    c2s.push(2, &frame(0x4, 0x0, 0, &sp));
    // Frame 3: SETTINGS ACK (empty payload).
    c2s.push(3, &frame(0x4, 0x1, 0, &[]));
    // Frame 4: PING.
    c2s.push(4, &frame(0x6, 0x0, 0, &[0; 8]));
    // Frame 5: WINDOW_UPDATE stream 1.
    c2s.push(5, &frame(0x8, 0x0, 1, &[0, 0, 0, 100]));
    // Frame 6: RST_STREAM stream 1.
    c2s.push(6, &frame(0x3, 0x0, 1, &[0, 0, 0, 0]));
    // Frame 7: PRIORITY stream 3.
    c2s.push(7, &frame(0x2, 0x0, 3, &[0, 0, 0, 0, 15]));
    // Frame 8: GOAWAY last-stream 3.
    c2s.push(8, &frame(0x7, 0x0, 0, &[0, 0, 0, 3, 0, 0, 0, 0]));

    let mut events = Vec::new();
    dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 7);

    let ev = find_event(&events, 2, 4);
    assert_eq!(ev.info.as_deref(), Some("SETTINGS"));
    let ids: Vec<u64> = ev
        .layer
        .fields
        .iter()
        .filter(|f| f.name == "http2.settings.id")
        .map(|f| match f.value {
            FieldValue::U64(v) => v,
            _ => panic!("settings.id not U64"),
        })
        .collect();
    let vals: Vec<u64> = ev
        .layer
        .fields
        .iter()
        .filter(|f| f.name == "http2.settings.value")
        .map(|f| match f.value {
            FieldValue::U64(v) => v,
            _ => panic!("settings.value not U64"),
        })
        .collect();
    assert_eq!(ids, vec![1, 3]);
    assert_eq!(vals, vec![4096, 100]);
    assert_eq!(field_u64(ev, "http2.length"), Some(12));

    // ACK: no setting fields.
    let ev = find_event(&events, 3, 4);
    assert_eq!(ev.info.as_deref(), Some("SETTINGS"));
    assert_eq!(field_str(ev, "http2.flags").as_deref(), Some("0x1"));
    assert!(field_u64(ev, "http2.settings.id").is_none());
    assert!(field_u64(ev, "http2.settings.value").is_none());

    for (frame_no, ftype, info, len, sid) in [
        (4u32, 6u64, "PING", 8u64, 0u64),
        (5, 8, "WINDOW_UPDATE", 4, 1),
        (6, 3, "RST_STREAM", 4, 1),
        (7, 2, "PRIORITY", 5, 3),
        (8, 7, "GOAWAY", 8, 0),
    ] {
        let ev = find_event(&events, frame_no, ftype);
        assert_eq!(ev.info.as_deref(), Some(info), "frame {}", frame_no);
        assert_eq!(field_u64(ev, "http2.length"), Some(len), "frame {}", frame_no);
        assert_eq!(field_u64(ev, "http2.streamid"), Some(sid), "frame {}", frame_no);
        assert_eq!(ev.layer.protocol, "http2");
        assert_eq!(ev.layer.name, "HTTP/2");
    }
}

#[test]
fn data_padded_and_push_promise() {
    let c2s = ByteStream::new();
    let mut s2c = ByteStream::new();

    // Frame 1: DATA with PADDED flag; payload = pad(2) + "hi" + 2 padding bytes.
    s2c.push(1, &frame(0x0, 0x8, 1, &[0x02, b'h', b'i', 0, 0]));
    // Frame 2: PUSH_PROMISE with END_HEADERS, promised stream id 2, request headers.
    let mut pp = vec![0u8, 0, 0, 2];
    pp.extend_from_slice(&hex("8286 84")); // :method GET, :scheme http, :path /
    s2c.push(2, &frame(0x5, 0x4, 1, &pp));

    let mut events = Vec::new();
    dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 2);

    let ev = find_event(&events, 1, 0);
    assert_eq!(ev.info.as_deref(), Some("DATA[1] len=2"));
    assert_eq!(field_u64(ev, "http2.data.len"), Some(2));
    assert_eq!(field_u64(ev, "http2.length"), Some(5));
    assert_eq!(field_str(ev, "http2.flags").as_deref(), Some("0x8"));

    let ev = find_event(&events, 2, 5);
    assert_eq!(field_str(ev, "http2.flags").as_deref(), Some("0x4"));
    assert_eq!(field_u64(ev, "http2.streamid"), Some(1));
    assert_eq!(field_u64(ev, "http2.length"), Some(7));
    assert_eq!(field_str(ev, "http2.headers.method").as_deref(), Some("GET"));
    assert_eq!(field_str(ev, "http2.headers.scheme").as_deref(), Some("http"));
    assert_eq!(field_str(ev, "http2.headers.path").as_deref(), Some("/"));
    assert_eq!(ev.info.as_deref(), Some("PUSH_PROMISE[1] GET /"));
}

#[test]
fn truncated_frames_emit_note_and_stop() {
    let mut c2s = ByteStream::new();
    let mut s2c = ByteStream::new();
    c2s.push(1, PREFACE);
    c2s.push(2, &frame(0x4, 0x0, 0, &[]));
    // Frame 3: PING header claims 8 payload bytes, only 3 present.
    let mut bad = frame(0x6, 0x0, 0, &[0; 8]);
    bad.truncate(9 + 3);
    c2s.push(3, &bad);

    // Server direction: truncated frame header (< 9 bytes).
    s2c.push(1, &[0, 0, 0, 1]);

    let mut events = Vec::new();
    dissect_stream(&c2s, &s2c, &mut events);

    let ev = find_event(&events, 2, 4);
    assert_eq!(ev.info.as_deref(), Some("SETTINGS"));

    let ev = events
        .iter()
        .find(|e| e.frame == 3 && has_note(e, "frame parse error"))
        .expect("missing parse error note on frame 3");
    assert_eq!(ev.layer.protocol, "http2");

    let ev = events
        .iter()
        .find(|e| e.frame == 1 && has_note(e, "frame parse error"))
        .expect("missing parse error note for truncated header");
    assert!(ev.layer.expert.iter().any(|x| x.severity == Severity::Note));
}

#[test]
fn hpack_decode_error_emits_note_and_continues() {
    let mut c2s = ByteStream::new();
    let s2c = ByteStream::new();
    c2s.push(1, PREFACE);
    // Frame 2: :method GET (82), then index 65 (0xc1) with an empty dynamic table.
    c2s.push(2, &frame(0x1, 0x4, 1, &hex("82c1")));
    // Frame 3: valid HEADERS after the failure.
    c2s.push(3, &frame(0x1, 0x4, 3, &hex("82")));

    let mut events = Vec::new();
    dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 2);

    let ev = find_event(&events, 2, 1);
    assert_eq!(field_str(ev, "http2.headers.method").as_deref(), Some("GET"));
    assert!(
        has_note(ev, "HPACK decode error:"),
        "expert = {:?}",
        ev.layer.expert
    );
    assert_eq!(ev.info.as_deref(), Some("HEADERS[1] GET"));

    let ev = find_event(&events, 3, 1);
    assert_eq!(field_str(ev, "http2.headers.method").as_deref(), Some("GET"));
    assert_eq!(ev.info.as_deref(), Some("HEADERS[3] GET"));
}

#[test]
fn split_preface_is_skipped() {
    let mut c2s = ByteStream::new();
    let s2c = ByteStream::new();
    // Preface split across two TCP frames.
    c2s.push(1, &PREFACE[..16]);
    c2s.push(2, &PREFACE[16..]);
    // Frame 3: SETTINGS.
    c2s.push(3, &frame(0x4, 0x0, 0, &[]));

    let mut events = Vec::new();
    dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].frame, 3);
    assert_eq!(events[0].info.as_deref(), Some("SETTINGS"));
    assert_eq!(field_u64(&events[0], "http2.type"), Some(4));
}

#[test]
fn incomplete_header_block_notes_missing_continuation() {
    let mut c2s = ByteStream::new();
    let s2c = ByteStream::new();
    c2s.push(1, PREFACE);
    // HEADERS without END_HEADERS and no following CONTINUATION.
    c2s.push(2, &frame(0x1, 0x0, 1, &hex("82")));

    let mut events = Vec::new();
    dissect_stream(&c2s, &s2c, &mut events);
    assert_eq!(events.len(), 1);
    let ev = &events[0];
    assert_eq!(ev.frame, 2);
    assert_eq!(field_u64(ev, "http2.type"), Some(1));
    assert_eq!(field_str(ev, "http2.headers.method").as_deref(), Some("GET"));
    assert!(has_note(ev, "missing CONTINUATION"));
}
